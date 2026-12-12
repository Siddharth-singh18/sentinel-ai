import os
import sqlite3
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from sentinel.main import app
from sentinel.store import database
from sentinel.worker import process_one


class Workflows(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        env = patch.dict(os.environ, {"SENTINEL_DB": str(Path(temp.name)/"sentinel.db"), "SENTINEL_DEMO": "0"})
        env.start()
        self.addCleanup(env.stop)
        self.client = self.enterContext(TestClient(app))
        self.admin = self.register("alpha@example.test", "Alpha Security")

    def register(self, email, organization):
        response = self.client.post("/api/v1/auth/register", json={
            "email":email,"organization":organization,"password":"safe-local-password",
        })
        self.assertEqual(response.status_code,201,response.text)
        return response.json()

    def call(self, method, path, body=None, session=None, **headers):
        identity = self.admin if session is None else session
        if identity:
            headers["Authorization"] = "Bearer "+identity["access_token"]
        return self.client.request(method,"/api/v1"+path,json=body,headers=headers)

    def event(self, index, event_type="login_failure"):
        return {"event_id":f"event-{index}", "source":"linux_auth", "event_type":event_type,
                "timestamp":(datetime.now(UTC)-timedelta(minutes=2)+timedelta(seconds=index)).isoformat(),
                "asset":{"hostname":"auth-lab"},"actor":{"username":"tester","source_ip":"192.0.2.9"}}

    def test_ingestion_to_audited_response_and_tenant_isolation(self):
        events = [self.event(index) for index in range(5)]
        # Deliver the earliest event last, so the engine evaluates an affected future window.
        response = self.call("POST","/events/batch",{"events":events[1:]+events[:1]})
        self.assertEqual(response.status_code,201,response.text)
        self.assertEqual(sum(len(item["alerts"]) for item in response.json()),1)
        self.assertTrue(self.call("POST","/events/ingest",events[0]).json()["duplicate"])
        self.assertEqual(len(self.call("GET","/events/search?q=auth-lab").json()),5)
        self.assertEqual(self.call("GET","/events/search?q=login%25").json(),[])
        self.assertEqual(self.call("GET","/analytics/overview?hours=24").json()["events"],5)
        incident = self.call("GET","/incidents?severity=high&q=auth-lab").json()[0]
        path = "/incidents/"+incident["id"]
        report = self.call("POST",path+"/investigate").json()["report"]
        self.assertEqual(len(report["evidence"]),5)
        self.assertTrue(report["guidance"])
        action = self.call("GET",path).json()["actions"][0]
        other = self.register("beta@example.test","Beta Security")
        self.assertEqual(self.call("GET",path,session=other).status_code,404)
        self.assertEqual(self.call("GET","/events/event-0",session=other).status_code,404)
        self.assertEqual(self.call("POST","/actions/"+action["id"]+"/approve",session=other).status_code,404)
        approved = self.call("POST","/actions/"+action["id"]+"/approve")
        self.assertEqual(approved.json()["status"],"Simulated")
        self.assertEqual(self.call("POST","/actions/"+action["id"]+"/approve").json(),approved.json())
        self.assertEqual(self.call("POST","/actions/"+action["id"]+"/reject").status_code,409)
        audit = [item["action"] for item in self.call("GET","/audit").json()]
        self.assertEqual(audit.count("action.approve"),1)
        with self.assertRaises(sqlite3.IntegrityError), database(True) as db:
            db.execute("DELETE FROM audit")

    def test_access_roles_and_session_rotation(self):
        member = {"email":"viewer@example.test","password":"safe-local-password","role":"viewer"}
        self.assertEqual(self.call("POST","/members",member).status_code,201)
        viewer = self.call("POST","/auth/login",{key:member[key] for key in ("email","password")},session=False).json()
        self.assertEqual(self.call("GET","/incidents",session=viewer).status_code,200)
        self.assertEqual(self.call("GET","/audit",session=viewer).status_code,403)
        self.assertEqual(self.call("POST","/events/ingest",self.event(0),session=viewer).status_code,403)
        old_refresh = {"refresh_token":viewer["refresh_token"]}
        renewed = self.call("POST","/auth/refresh",old_refresh,session=False)
        self.assertEqual(renewed.status_code,200)
        self.assertEqual(self.call("POST","/auth/refresh",old_refresh,session=False).status_code,401)
        self.assertEqual(self.call("GET","/incidents",session=viewer).status_code,401)
        self.assertEqual(self.call("GET","/incidents",session=renewed.json()).status_code,200)
        self.assertEqual(self.call("GET","/organizations",session={"access_token":"local-demo"}).status_code,401)

    def test_collector_queue_and_idempotency(self):
        key = self.call("POST","/api-keys",{"name":"lab collector"}).json()
        headers = {"X-API-Key":key["key"],"Idempotency-Key":"same-delivery-key"}
        batch = {"events":[self.event(0,"privilege_change")]}
        enqueue = self.call("POST","/events/jobs",batch,session=False,**headers)
        self.assertEqual(enqueue.status_code,202,enqueue.text)
        job = enqueue.json()["id"]
        self.assertEqual(self.call("POST","/events/jobs",batch,session=False,**headers).json()["id"],job)
        self.assertEqual(self.call("POST","/events/jobs",{"events":[self.event(1)]},session=False,**headers).status_code,409)
        self.assertTrue(process_one())
        self.assertFalse(process_one())
        done = self.call("GET","/events/jobs/"+job,session=False,**headers).json()
        self.assertEqual(done["status"],"completed")
        self.assertEqual(len(done["result"][0]["alerts"]),1)
        self.assertEqual(self.call("GET","/alerts",session=False,**headers).status_code,403)
        self.assertEqual(self.call("DELETE","/api-keys/"+key["id"]).status_code,204)
        self.assertEqual(self.call("GET","/events/jobs/"+job,session=False,**headers).status_code,401)

    def test_document_citations_and_import_validation(self):
        doc = self.call("POST","/knowledge/documents",{"title":"Test playbook","body":"Larkspur policy requires evidence review."}).json()
        result = self.call("POST","/copilot/chat",{"message":"Larkspur"}).json()
        self.assertEqual(result["citations"][0]["id"],doc["id"])
        other = self.register("elsewhere@example.test","Another team")
        self.assertEqual(self.call("POST","/copilot/chat",{"message":"Larkspur"},session=other).json()["citations"],[])
        csv = "source,event_type,hostname\napplication,heartbeat,app-lab\n"
        self.assertEqual(self.call("POST","/events/import",{"format":"csv","content":csv}).status_code,201)
        self.assertEqual(self.call("POST","/events/import",{"format":"csv","content":"source\napplication"}).status_code,422)
        self.assertEqual(self.call("POST","/events/ingest",{**self.event(0),"timestamp":"2026-12-11T10:00:00"}).status_code,422)

    def test_watchlist_is_scoped_and_cited(self):
        indicator = self.call("POST","/indicators",{
            "ip":"192.0.2.9","label":"Lab indicator","source":"Synthetic lab",
        })
        self.assertEqual(indicator.status_code,201,indicator.text)
        self.assertEqual(len(self.call("POST","/events/ingest",self.event(0,"login_success")).json()["alerts"]),1)
        incident = self.call("GET","/incidents").json()[0]
        report = self.call("POST",f"/incidents/{incident['id']}/investigate").json()["report"]
        self.assertEqual(report["indicator_matches"][0]["ip"],"192.0.2.9")
        other = self.register("other@example.test","Other team")
        self.assertEqual(self.call("GET","/indicators",session=other).json(),[])
        self.assertEqual(self.call("POST","/events/ingest",self.event(0,"login_success"),session=other).json()["alerts"],[])
        self.assertEqual(self.call("DELETE","/indicators/"+indicator.json()["id"]).status_code,204)
        self.assertEqual(self.call("POST","/events/ingest",self.event(1,"login_success")).json()["alerts"],[])

    def test_request_size_limit(self):
        oversize = self.client.post("/api/v1/events/batch",content=b"x"*2_000_001)
        self.assertEqual(oversize.status_code,413)


if __name__ == "__main__":
    unittest.main()
