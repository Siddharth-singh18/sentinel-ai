import asyncio
import csv
import hashlib
import io
import json
import os
import re
import secrets
from contextlib import asynccontextmanager, contextmanager
from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Literal

from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel, Field, StringConstraints, field_validator
from starlette.concurrency import run_in_threadpool
from typing import Annotated

from .analysis import activity_model, retrieve
from .copilot import rank_passages
from .worker import process_one
from .store import DEMO, Postgres, audit, bootstrap, bucket, consume_quota, database, indicator_rule, ingest, now, rows, setup, uid

Severity = Literal["info", "low", "medium", "high", "critical"]
Label = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]


@asynccontextmanager
async def lifespan(app):
    with database() as db:
        setup(db)
    provision_hosted_workspace()
    yield


app = FastAPI(title="Sentinel AI API", version="0.1.0", lifespan=lifespan)


class BodyLimit:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] not in {"POST", "PATCH", "PUT"}:
            return await self.app(scope, receive, send)
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body.extend(message.get("body", b""))
            if len(body) > 2_000_000:
                response = Response('{"detail":"Request exceeds 2 MB"}', status_code=413, media_type="application/json")
                return await response(scope, receive, send)
            if not message.get("more_body"):
                break
        sent = False

        async def replay():
            nonlocal sent
            if sent:
                return await receive()
            sent = True
            return {"type":"http.request","body":bytes(body),"more_body":False}

        await self.app(scope, replay, send)


app.add_middleware(BodyLimit)


def error(status, detail):
    raise HTTPException(status, detail)


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def quota(bucket, maximum, seconds):
    retry = consume_quota(digest(bucket), maximum, seconds)
    if retry:
        raise HTTPException(429, "Rate limit reached", headers={"Retry-After": str(retry)})


def client_key(request):
    return request.client.host if request.client else "local"


def password_hash(password, salt):
    return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1).hex()


def new_session(db, user):
    access, refresh = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
    db.execute("DELETE FROM sessions WHERE refresh_expires<=?", (now(),))
    db.execute("INSERT INTO sessions VALUES (?,?,?,?,?)",
               (digest(access), user["id"], digest(refresh), now()+900, now()+7*86400))
    return {"access_token": access, "refresh_token": refresh, "expires_in": 900,
            "user": {"email": user["email"], "role": user["role"], "tenant": user["tenant"]}}


def principal(authorization: str = Header(default=""), x_api_key: str = Header(default="")):
    with database() as db:
        if x_api_key:
            row = db.execute("SELECT id,tenant FROM api_keys WHERE digest=?", (digest(x_api_key),)).fetchone()
            if row:
                return {**dict(row), "role": "collector"}
            error(401, "Invalid collector key")
        if authorization == "Bearer local-demo" and os.getenv("SENTINEL_DEMO", "0") == "1":
            return {"id": "demo-analyst", "tenant": DEMO, "role": "admin"}
        if authorization.startswith("Bearer "):
            user = db.execute("""SELECT u.id,u.tenant,u.role FROM users u JOIN sessions s ON s.user_id=u.id
                WHERE s.token=? AND s.expires>?""", (digest(authorization[7:]), now())).fetchone()
            if user:
                return dict(user)
    error(401, "Sign in to continue")


def permit(*roles):
    def check(user=Depends(principal)):
        if user["role"] not in roles:
            error(403, "This role cannot perform the operation")
        return user
    return check


read = permit("admin", "manager", "analyst", "viewer")
write = permit("admin", "manager", "analyst")
manage = permit("admin", "manager")
collect = permit("admin", "manager", "analyst", "collector")
V = "/api/v1"


@contextmanager
def workspace(user, mutate=False):
    with database(mutate) as db:
        yield db, user["tenant"]


def get(db, tenant, table, item_id):
    row = db.execute(f"SELECT * FROM {table} WHERE tenant=? AND id=?", (tenant,item_id)).fetchone()
    if not row:
        error(404, "Record not found")
    return dict(row)


def record(db, user, action, target):
    audit(db, user["tenant"], user["id"], action, target)


class Credentials(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=12, max_length=128)

    @field_validator("email")
    @classmethod
    def validate_email(cls, value):
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
            raise ValueError("Enter a valid email")
        return value.lower()


class Registration(Credentials):
    organization: Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=100)]


class Member(Credentials):
    role: Literal["manager", "analyst", "viewer"]


class Refresh(BaseModel):
    refresh_token: str = Field(min_length=16,max_length=256)


class Name(BaseModel):
    name: Label


class AssetInput(BaseModel):
    hostname: str = Field(min_length=1,max_length=253,pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")
    kind: str = Field(default="Endpoint",max_length=50)


class Actor(BaseModel):
    username: str = Field(default="",max_length=150)
    source_ip: str = Field(default="",max_length=45)

    @field_validator("source_ip")
    @classmethod
    def validate_ip(cls, value):
        return str(ip_address(value)) if value else ""


class Event(BaseModel):
    event_id: str = Field(default="",max_length=128)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    schema_version: Literal["1.0"] = "1.0"
    source: str = Field(min_length=1,max_length=80)
    event_type: str = Field(min_length=1,max_length=80)
    category: str = Field(default="activity",max_length=80)
    severity: Severity = "info"
    actor: Actor = Field(default_factory=Actor)
    asset: AssetInput
    outcome: str = Field(default="",max_length=50)
    metadata: dict = Field(default_factory=dict)

    @field_validator("timestamp")
    @classmethod
    def validate_time(cls, value):
        if value.utcoffset() is None:
            raise ValueError("Use a timestamp with a timezone")
        if value.timestamp() > now()+300 or value.year < 1970:
            raise ValueError("Timestamp is outside the supported range")
        return value

    def normalized(self):
        return {**self.model_dump(mode="json"), "timestamp": self.timestamp.timestamp()}


class Batch(BaseModel):
    events: list[Event] = Field(min_length=1,max_length=500)


class Import(BaseModel):
    format: Literal["json", "csv", "linux_auth"]
    content: str = Field(min_length=1,max_length=1_000_000)


class RuleInput(BaseModel):
    name: Label
    event_type: str = Field(min_length=1,max_length=80)
    threshold: int = Field(ge=1,le=1000)
    window: int = Field(ge=1,le=86400)
    severity: Severity
    enabled: bool = True


class IncidentUpdate(BaseModel):
    status: Literal["Open","Investigating","Resolved","Closed"]
    assignee: str = Field(default="",max_length=150)


class Document(BaseModel):
    title: str = Field(min_length=1,max_length=180)
    body: str = Field(min_length=1,max_length=20000)


class Indicator(BaseModel):
    ip: str = Field(max_length=45)
    label: Label
    source: Label

    @field_validator("ip")
    @classmethod
    def canonical_ip(cls,value):
        return str(ip_address(value.strip()))


class Chat(BaseModel):
    message: str = Field(min_length=1,max_length=1000)


@app.get("/")
def root():
    return {"service": "Sentinel AI", "docs": "/docs"}


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/ready")
def ready():
    with database() as db:
        db.execute("SELECT 1 FROM organizations LIMIT 1")
    return {"status": "ready"}


def registration_enabled():
    return os.getenv("SENTINEL_REGISTRATION", "1") == "1"


@app.get(V+"/auth/config")
def config():
    return {"demo": os.getenv("SENTINEL_DEMO", "0") == "1", "registration": registration_enabled()}


def create_workspace(db, body: Registration, audit_action):
    if db.execute("SELECT 1 FROM users WHERE email=?", (body.email,)).fetchone():
        error(409, "Email already registered")
    tenant, user_id, salt = uid(), uid(), secrets.token_hex(16)
    bootstrap(db, tenant, body.organization)
    db.execute("INSERT INTO users VALUES (?,?,?,?,?)",
               (user_id,tenant,body.email,salt+":"+password_hash(body.password,salt),"admin"))
    audit(db, tenant,user_id,audit_action,tenant)
    return {"id":user_id,"tenant":tenant,"email":body.email,"role":"admin"}


def provision_hosted_workspace():
    email = os.getenv("SENTINEL_ADMIN_EMAIL")
    password = os.getenv("SENTINEL_ADMIN_PASSWORD")
    if not email and not password:
        return
    if not email or not password:
        raise RuntimeError("Set both SENTINEL_ADMIN_EMAIL and SENTINEL_ADMIN_PASSWORD")
    with database(True) as db:
        if not db.execute("SELECT 1 FROM users WHERE email=?",(email.lower(),)).fetchone():
            try:
                body = Registration(email=email,password=password,
                                    organization=os.getenv("SENTINEL_ORGANIZATION","Sentinel Staging"))
            except ValueError:
                raise RuntimeError("Invalid hosted administrator configuration") from None
            create_workspace(db,body,"organization.provisioned")


def wake_ingestion(tasks):
    if os.getenv("SENTINEL_INLINE_WORKER","0") == "1":
        tasks.add_task(process_one)


@app.post(V+"/auth/register", status_code=201)
def register(body: Registration, request: Request):
    if not registration_enabled():
        error(403, "Workspace registration is disabled")
    quota("register:"+client_key(request), 20, 600)
    with database(True) as db:
        return new_session(db, create_workspace(db,body,"organization.registered"))


@app.post(V+"/auth/login")
def login(body: Credentials, request: Request):
    quota("login-host:"+client_key(request), 60, 300)
    quota("login-user:"+body.email, 10, 300)
    with database(True) as db:
        user = db.execute("SELECT * FROM users WHERE email=?", (body.email,)).fetchone()
        salt, expected = user["password"].split(":") if user else ("00"*16,"00"*64)
        if not secrets.compare_digest(expected,password_hash(body.password,salt)) or not user:
            error(401, "Invalid credentials")
        audit(db,user["tenant"],user["id"],"session.login",user["id"])
        return new_session(db,user)


@app.post(V+"/auth/refresh")
def refresh(body: Refresh, request: Request):
    quota("refresh:"+client_key(request), 120, 60)
    with database(True) as db:
        token = digest(body.refresh_token)
        user = db.execute("""SELECT u.* FROM users u JOIN sessions s ON s.user_id=u.id
            WHERE s.refresh=? AND s.refresh_expires>?""", (token,now())).fetchone()
        if not user:
            error(401,"Session expired")
        db.execute("DELETE FROM sessions WHERE refresh=?", (token,))
        return new_session(db,user)


@app.post(V+"/auth/logout", status_code=204)
def logout(body: Refresh):
    with database(True) as db:
        db.execute("DELETE FROM sessions WHERE refresh=?", (digest(body.refresh_token),))


@app.get(V+"/organizations")
def organizations(user=Depends(read)):
    with workspace(user) as (db,t):
        return rows(db,"SELECT id,name FROM organizations WHERE id=?", (t,))


@app.post(V+"/members", status_code=201)
def add_member(body: Member, user=Depends(permit("admin"))):
    with workspace(user,True) as (db,t):
        if db.execute("SELECT 1 FROM users WHERE email=?", (body.email,)).fetchone():
            error(409,"Email already registered")
        member_id,salt = uid(),secrets.token_hex(16)
        db.execute("INSERT INTO users VALUES (?,?,?,?,?)",
                   (member_id,t,body.email,salt+":"+password_hash(body.password,salt),body.role))
        record(db,user,"member.created",member_id)
        return {"id":member_id,"email":body.email,"role":body.role}


@app.get(V+"/assets")
def assets(user=Depends(read)):
    with workspace(user) as (db,t):
        return rows(db,"""SELECT a.*, (SELECT count(*) AS total FROM events e WHERE e.tenant=a.tenant AND e.hostname=a.hostname) AS events,
            (SELECT max(timestamp) FROM events e WHERE e.tenant=a.tenant AND e.hostname=a.hostname) AS last_seen
            FROM assets a WHERE tenant=? ORDER BY hostname LIMIT 500""",(t,))


@app.post(V+"/assets", status_code=201)
def add_asset(body: AssetInput,user=Depends(write)):
    with workspace(user,True) as (db,t):
        asset_id = uid()
        if not db.execute("INSERT INTO assets VALUES (?,?,?,?,?) ON CONFLICT(tenant,hostname) DO NOTHING",
                          (asset_id,t,body.hostname.lower(),body.kind,now())).rowcount:
            error(409,"Hostname already registered")
        record(db,user,"asset.registered",asset_id)
        return get(db,t,"assets",asset_id)


def ingest_batch(events,user):
    quota("ingest:"+user["id"], 300, 60)
    with workspace(user,True) as (db,t):
        result = [ingest(db,t,item.normalized()) for item in events]
        record(db,user,"events.ingested",str(sum(not item["duplicate"] for item in result)))
        return result


@app.post(V+"/events/ingest",status_code=201)
def ingest_one(body: Event,user=Depends(collect)):
    return ingest_batch([body],user)[0]


@app.post(V+"/events/batch",status_code=201)
def batch(body: Batch,user=Depends(collect)):
    return ingest_batch(body.events,user)


@app.post(V+"/events/jobs",status_code=202)
def enqueue(body: Batch, tasks: BackgroundTasks, idempotency_key: Annotated[str, Header(min_length=8,max_length=128)],
            user=Depends(collect)):
    quota("ingest:"+user["id"], 300, 60)
    canonical = body.model_dump(mode="json",exclude_unset=True)
    fingerprint = digest(json.dumps(canonical,sort_keys=True,separators=(",",":")))
    with workspace(user,True) as (db,t):
        existing = db.execute("SELECT id,fingerprint,status FROM ingestion_jobs WHERE tenant=? AND request_key=?",
                              (t,idempotency_key)).fetchone()
        if existing:
            if existing["fingerprint"] != fingerprint:
                error(409,"Idempotency key already used with a different batch")
            if existing["status"] == "queued":
                wake_ingestion(tasks)
            return {"id":existing["id"],"status":existing["status"]}
        queued = db.execute("SELECT count(*) AS total FROM ingestion_jobs WHERE tenant=? AND status='queued'",(t,)).fetchone()["total"]
        if queued >= 100:
            raise HTTPException(429,"Workspace ingestion queue is full",headers={"Retry-After":"5"})
        job_id,created = uid(),now()
        payload = json.dumps([event.normalized() for event in body.events])
        db.execute("""INSERT INTO ingestion_jobs(id,tenant,actor,request_key,fingerprint,payload,status,available,created)
            VALUES (?,?,?,?,?,?,'queued',?,?)""",(job_id,t,user["id"],idempotency_key,fingerprint,payload,created,created))
        record(db,user,"ingestion.queued",job_id)
        wake_ingestion(tasks)
        return {"id":job_id,"status":"queued"}


@app.get(V+"/events/jobs/{item_id}")
def job_status(item_id: str,tasks: BackgroundTasks,user=Depends(collect)):
    with workspace(user) as (db,t):
        job = get(db,t,"ingestion_jobs",item_id)
        if user["role"]=="collector" and user["id"]!=job["actor"]:
            error(404,"Record not found")
        if job["status"] == "queued":
            wake_ingestion(tasks)
        return {"id":job["id"],"status":job["status"],"attempts":job["attempts"],
                "result":json.loads(job["result"]) if job["result"] else None}


@app.post(V+"/events/import",status_code=201)
def import_events(body: Import,user=Depends(collect)):
    try:
        if body.format == "json":
            data = json.loads(body.content)
            data = data if isinstance(data,list) else [data]
        elif body.format == "csv":
            data = []
            for row in csv.DictReader(io.StringIO(body.content)):
                data.append({**{k:v for k,v in row.items() if v and k in Event.model_fields and k not in {"asset","actor","metadata"}},
                             "asset":{"hostname":row.get("hostname")}, "actor":{"username":row.get("username") or "", "source_ip":row.get("source_ip") or ""}})
        else:
            data = []
            for line in body.content.splitlines():
                if not line.strip():
                    continue
                match = re.fullmatch(r"(\S+)\s+(\S+)\s+sshd(?:\[\d+\])?: (Failed|Accepted) password for (?:invalid user )?(\S+) from (\S+) port \d+(?: ssh2)?",line.strip())
                if not match:
                    error(422,"Expected ISO timestamp, hostname and an sshd password result")
                timestamp,hostname,result,username,ip = match.groups()
                data.append({"timestamp":timestamp,"event_id":digest(line.strip()),"asset":{"hostname":hostname},
                             "source":"linux_auth","event_type":"login_failure" if result=="Failed" else "login_success",
                             "actor":{"username":username,"source_ip":ip},"metadata":{"raw_line":line}})
        validated = Batch(events=data)
    except (ValueError,csv.Error):
        error(422,"Invalid import data. Check required fields and the 500-event batch limit")
    return ingest_batch(validated.events,user)


@app.get(V+"/events/search")
def search(q: str=Query("",max_length=150),severity: Severity | None=None,
           limit: int=Query(50,ge=1,le=200),offset: int=Query(0,ge=0),user=Depends(read)):
    with workspace(user) as (db,t):
        like = "%"+q.replace("\\","\\\\").replace("%","\\%").replace("_","\\_")+"%"
        return rows(db,"""SELECT id,timestamp,source,event_type,severity,username,ip,hostname FROM events
            WHERE tenant=? AND (CAST(? AS TEXT) IS NULL OR severity=?) AND
            (event_type LIKE ? ESCAPE '\\' OR source LIKE ? ESCAPE '\\' OR hostname LIKE ? ESCAPE '\\'
            OR username LIKE ? ESCAPE '\\' OR ip LIKE ? ESCAPE '\\' OR id LIKE ? ESCAPE '\\')
            ORDER BY timestamp DESC,id LIMIT ? OFFSET ?""",(t,severity,severity,*([like]*6),limit,offset))


@app.get(V+"/events/{item_id}")
def event_detail(item_id: str,user=Depends(read)):
    with workspace(user) as (db,t):
        row = get(db,t,"events",item_id)
        return {**row,"payload":json.loads(row["payload"])}


@app.get(V+"/rules")
def rules(user=Depends(read)):
    with workspace(user) as (db,t):
        return [{**rule,"enabled":bool(rule["enabled"])} for rule in
                rows(db,"SELECT * FROM rules WHERE tenant=? ORDER BY name LIMIT 500",(t,))]


@app.post(V+"/rules",status_code=201)
def add_rule(body: RuleInput,user=Depends(manage)):
    with workspace(user,True) as (db,t):
        rule_id = uid()
        db.execute("INSERT INTO rules VALUES (?,?,?,?,?,?,?,?,1)",
                   (rule_id,t,body.name,body.event_type,body.threshold,body.window,body.severity,int(body.enabled)))
        record(db,user,"rule.created",rule_id)
        return get(db,t,"rules",rule_id)


@app.put(V+"/rules/{item_id}")
def update_rule(item_id: str,body: RuleInput,user=Depends(manage)):
    with workspace(user,True) as (db,t):
        get(db,t,"rules",item_id)
        if item_id == "indicator:"+t:
            error(409,"Manage watchlisted addresses from Threat Intel")
        db.execute("""UPDATE rules SET name=?,event_type=?,threshold=?,"window"=?,severity=?,enabled=?,version=version+1
            WHERE id=? AND tenant=?""", (body.name,body.event_type,body.threshold,body.window,body.severity,int(body.enabled),item_id,t))
        record(db,user,"rule.updated",item_id)
        return get(db,t,"rules",item_id)


@app.get(V+"/alerts")
def alerts(limit: int=Query(100,ge=1,le=200),offset: int=Query(0,ge=0),
           severity: Severity | None=None,user=Depends(read)):
    with workspace(user) as (db,t):
        return rows(db,"""SELECT * FROM alerts WHERE tenant=? AND (CAST(? AS TEXT) IS NULL OR severity=?)
            ORDER BY timestamp DESC,id LIMIT ? OFFSET ?""",(t,severity,severity,limit,offset))


@app.get(V+"/incidents")
def incidents(limit: int=Query(100,ge=1,le=200),offset: int=Query(0,ge=0),
              severity: Severity | None=None,q: str=Query("",max_length=150),user=Depends(read)):
    with workspace(user) as (db,t):
        find = "strpos" if isinstance(db,Postgres) else "instr"
        return rows(db,f"""SELECT * FROM incidents WHERE tenant=? AND (CAST(? AS TEXT) IS NULL OR severity=?)
            AND {find}(lower(title || ' ' || hostname || ' ' || status),?)>0
            ORDER BY updated DESC,id LIMIT ? OFFSET ?""",(t,severity,severity,q.lower(),limit,offset))


@app.get(V+"/incidents/{item_id}")
def incident_detail(item_id: str,user=Depends(read)):
    with workspace(user) as (db,t):
        incident = get(db,t,"incidents",item_id)
        related = rows(db,"SELECT * FROM alerts WHERE tenant=? AND incident_id=? ORDER BY timestamp",(t,item_id))
        reports = rows(db,"SELECT * FROM investigations WHERE tenant=? AND incident_id=? ORDER BY created DESC LIMIT 10",(t,item_id))
        return {**incident,"alerts":related,"investigations":[{**r,"report":json.loads(r["report"])} for r in reports],
                "actions":rows(db,"SELECT * FROM actions WHERE tenant=? AND incident_id=? ORDER BY expires DESC",(t,item_id))}


@app.patch(V+"/incidents/{item_id}")
def update_incident(item_id: str,body: IncidentUpdate,user=Depends(write)):
    with workspace(user,True) as (db,t):
        incident = get(db,t,"incidents",item_id)
        transitions = {"Open":{"Investigating","Resolved"},"Investigating":{"Open","Resolved"},
                       "Resolved":{"Open","Closed"},"Closed":{"Open"}}
        if body.status != incident["status"] and body.status not in transitions[incident["status"]]:
            error(409,"Invalid incident transition")
        db.execute("UPDATE incidents SET status=?,assignee=? WHERE tenant=? AND id=?",(body.status,body.assignee,t,item_id))
        if body.status in {"Resolved","Closed"}:
            db.execute("UPDATE actions SET status='Cancelled' WHERE tenant=? AND incident_id=? AND status='Pending'",(t,item_id))
        record(db,user,"incident.updated",item_id)
        return get(db,t,"incidents",item_id)


@app.post(V+"/incidents/{item_id}/investigate")
def investigate(item_id: str,user=Depends(write)):
    with workspace(user,True) as (db,t):
        incident = get(db,t,"incidents",item_id)
        if incident["status"] in {"Resolved","Closed"}:
            error(409,"Reopen the incident before investigating")
        related = rows(db,"SELECT * FROM alerts WHERE tenant=? AND incident_id=? ORDER BY timestamp DESC LIMIT 20",(t,item_id))
        references = list(dict.fromkeys(e for alert in related for e in json.loads(alert["evidence"])))[:30]
        evidence = [get(db,t,"events",event_id) for event_id in references]
        addresses = {event["ip"] for event in evidence if event["ip"]}
        hits = [dict(hit) for ip in sorted(addresses) if (hit := db.execute(
            "SELECT id,ip,label,source FROM indicators WHERE tenant=? AND ip=?", (t,ip)).fetchone())]
        citations = [{"id":e["id"],"source":e["source"],"event_type":e["event_type"],"timestamp":e["timestamp"]} for e in evidence]
        guidance = retrieve(db,t,incident["title"])
        report = {"summary":f"{len(related)} correlated alert(s) and {len(evidence)} recorded event(s) support review of {incident['hostname']}.",
                  "uncertainty":"Compromise and impact remain unverified. Confirm the activity with the asset owner.",
                  "evidence":citations,"guidance":guidance,"indicator_matches":hits,
                  "trace":["Read tenant incident","Resolve linked alerts","Verify event references",
                           "Check workspace watchlist","Retrieve tenant playbooks"]}
        report_id = uid()
        db.execute("INSERT INTO investigations VALUES (?,?,?,?,?)",(report_id,t,item_id,now(),json.dumps(report)))
        db.execute("UPDATE incidents SET status='Investigating' WHERE tenant=? AND id=?",(t,item_id))
        record(db,user,"investigation.completed",report_id)
        action = db.execute("""SELECT id FROM actions WHERE tenant=? AND incident_id=? AND
            (status='Simulated' OR (status='Pending' AND expires>?))""",(t,item_id,now())).fetchone()
        if evidence and not action:
            action_id = uid()
            db.execute("INSERT INTO actions VALUES (?,?,?,?,?,?,?,?,?)",
                       (action_id,t,item_id,incident["hostname"],"Preserve evidence","Pending",now()+86400,None,None))
            record(db,user,"action.proposed",action_id)
        return {"id":report_id,"report":report}


@app.post(V+"/actions/{item_id}/{decision}")
def decide(item_id: str,decision: Literal["approve","reject"],user=Depends(manage)):
    with workspace(user,True) as (db,t):
        action = get(db,t,"actions",item_id)
        final = "Simulated" if decision=="approve" else "Rejected"
        if action["status"] == final:
            return action
        incident = get(db,t,"incidents",action["incident_id"])
        if action["status"] != "Pending" or action["expires"] <= now() or incident["status"] != "Investigating":
            error(409,"Action is unavailable or expired")
        result = "Evidence preservation recorded in simulation." if decision=="approve" else "Proposal rejected."
        db.execute("UPDATE actions SET status=?,decided_by=?,result=? WHERE tenant=? AND id=?",
                   (final,user["id"],result,t,item_id))
        record(db,user,"action."+decision,item_id)
        return get(db,t,"actions",item_id)


@app.get(V+"/knowledge/documents")
def documents(user=Depends(read)):
    with workspace(user) as (db,t):
        return rows(db,"SELECT * FROM documents WHERE tenant=? ORDER BY created DESC LIMIT 500",(t,))


@app.get(V+"/indicators")
def indicators(user=Depends(read)):
    with workspace(user) as (db,t):
        return rows(db,"SELECT id,ip,label,source,created FROM indicators WHERE tenant=? ORDER BY created DESC LIMIT 500",(t,))


@app.post(V+"/indicators",status_code=201)
def add_indicator(body: Indicator,user=Depends(manage)):
    with workspace(user,True) as (db,t):
        item_id = uid()
        if not db.execute("INSERT INTO indicators VALUES (?,?,?,?,?,?) ON CONFLICT(tenant,ip) DO NOTHING",
                          (item_id,t,body.ip,body.label,body.source,now())).rowcount:
            error(409,"Address is already on the watchlist")
        indicator_rule(db,t)
        record(db,user,"indicator.created",item_id)
        return get(db,t,"indicators",item_id)


@app.delete(V+"/indicators/{item_id}",status_code=204)
def delete_indicator(item_id: str,user=Depends(manage)):
    with workspace(user,True) as (db,t):
        get(db,t,"indicators",item_id)
        db.execute("DELETE FROM indicators WHERE tenant=? AND id=?",(t,item_id))
        record(db,user,"indicator.removed",item_id)


@app.post(V+"/knowledge/documents",status_code=201)
def add_document(body: Document,user=Depends(manage)):
    with workspace(user,True) as (db,t):
        doc_id = uid()
        db.execute("INSERT INTO documents VALUES (?,?,?,?,?)",(doc_id,t,body.title,body.body,now()))
        record(db,user,"knowledge.indexed",doc_id)
        return get(db,t,"documents",doc_id)


@app.post(V+"/copilot/chat")
def chat(body: Chat,user=Depends(read)):
    quota("copilot:"+user["id"],30,60)
    with workspace(user) as (db,t):
        matches = retrieve(db,t,body.message)
    if user["tenant"] != DEMO:
        matches = rank_passages(body.message,matches)
    return {"answer": "\n\n".join(f"[{index}] {item['body']}" for index,item in enumerate(matches,1))
            if matches else "No matching playbook passages. Try authentication, privileges, network egress, or evidence handling.",
            "citations":matches}


@app.get(V+"/models")
def models(user=Depends(read)):
    with workspace(user) as (db,t):
        return activity_model(db,t)


@app.get(V+"/audit")
def audit_log(user=Depends(manage)):
    with workspace(user) as (db,t):
        return rows(db,"SELECT * FROM audit WHERE tenant=? ORDER BY id DESC LIMIT 200",(t,))


@app.get(V+"/api-keys")
def api_keys(user=Depends(manage)):
    with workspace(user) as (db,t):
        return rows(db,"SELECT id,name,created FROM api_keys WHERE tenant=? ORDER BY created DESC",(t,))


@app.post(V+"/api-keys",status_code=201)
def create_key(body: Name,user=Depends(manage)):
    with workspace(user,True) as (db,t):
        key_id,secret = uid(),"sa_"+secrets.token_urlsafe(32)
        db.execute("INSERT INTO api_keys VALUES (?,?,?,?,?)",(key_id,t,body.name,digest(secret),now()))
        record(db,user,"collector.created",key_id)
        return {"id":key_id,"name":body.name,"key":secret}


@app.delete(V+"/api-keys/{item_id}",status_code=204)
def revoke_key(item_id: str,user=Depends(manage)):
    with workspace(user,True) as (db,t):
        get(db,t,"api_keys",item_id)
        db.execute("DELETE FROM api_keys WHERE tenant=? AND id=?",(t,item_id))
        record(db,user,"collector.revoked",item_id)


@app.get(V+"/analytics/overview")
def overview(hours: Literal["1","24","168"]="24",user=Depends(read)):
    with workspace(user) as (db,t):
        end = now()
        since = end-int(hours)*3600
        step = {1:300,24:3600,168:21600}[int(hours)]
        first = int(since//step+1)*step
        buckets = rows(db,f"""SELECT {bucket(db,"timestamp","?")}*? AS time,count(*) AS events
            FROM events WHERE tenant=? AND timestamp>=? AND timestamp<=? GROUP BY time""",(step,step,t,since,end))
        alert_buckets = rows(db,f"""SELECT {bucket(db,"timestamp","?")}*? AS time,count(*) AS alerts
            FROM alerts WHERE tenant=? AND timestamp>=? AND timestamp<=? GROUP BY time""",(step,step,t,since,end))
        events_by_time = {item["time"]:item["events"] for item in buckets}
        alerts_by_time = {item["time"]:item["alerts"] for item in alert_buckets}
        severity = rows(db,"SELECT severity,count(*) AS total FROM alerts WHERE tenant=? AND timestamp BETWEEN ? AND ? GROUP BY severity",(t,since,end))
        previous = db.execute("SELECT count(*) AS total FROM events WHERE tenant=? AND timestamp>=? AND timestamp<?",(t,since-int(hours)*3600,since)).fetchone()["total"]
        incidents_data = rows(db,"SELECT * FROM incidents WHERE tenant=? ORDER BY updated DESC LIMIT 5",(t,))
        return {"events":sum(events_by_time.values()),"previous_events":previous,"alerts":sum(alerts_by_time.values()),
                "incidents":db.execute("SELECT count(*) AS total FROM incidents WHERE tenant=? AND status IN ('Open','Investigating')",(t,)).fetchone()["total"],
                "assets":db.execute("SELECT count(*) AS total FROM assets WHERE tenant=?",(t,)).fetchone()["total"],
                "sources":db.execute("SELECT count(DISTINCT source) AS total FROM events WHERE tenant=? AND timestamp BETWEEN ? AND ?",(t,since,end)).fetchone()["total"],
                "severity":severity,"recent":incidents_data,
                "series":[{"time":time,"events":events_by_time.get(time,0),"alerts":alerts_by_time.get(time,0)}
                          for time in range(first-step,int(end)+1,step)]}


@app.get(V+"/stream/alerts")
async def stream(request: Request,user=Depends(read),last_event_id: int=Header(default=0,ge=0),
                 authorization: str=Header(default="")):
    def fetch(last):
        with workspace(user) as (db,t):
            cursor = "event_cursor" if isinstance(db,Postgres) else "rowid"
            return rows(db,f"""SELECT {cursor} AS cursor,id,title,severity,timestamp FROM alerts
                WHERE tenant=? AND {cursor}>? ORDER BY {cursor} LIMIT 50""",(t,last))

    async def generate():
        last = last_event_id
        end = now()+60
        while now()<end and not await request.is_disconnected():
            try:
                await run_in_threadpool(principal,authorization,"")
            except HTTPException:
                return
            results = await run_in_threadpool(fetch,last)
            for item in results:
                last = item["cursor"]
                yield f"id: {last}\ndata: {json.dumps(item)}\n\n"
            yield ": heartbeat\n\n"
            await asyncio.sleep(3)
    return StreamingResponse(generate(),media_type="text/event-stream",headers={"Cache-Control":"no-cache","X-Accel-Buffering":"no"})
