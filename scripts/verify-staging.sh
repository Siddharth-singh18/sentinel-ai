#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

export SENTINEL_DOMAIN=localhost SENTINEL_BIND=127.0.0.1
export SENTINEL_HTTP_PORT=${SENTINEL_STAGING_TEST_HTTP_PORT:-18080}
export SENTINEL_HTTPS_PORT=${SENTINEL_STAGING_TEST_HTTPS_PORT:-18443}
export COMPOSE_PROJECT_NAME="sentinel-staging-test-$$"
export COMPOSE_FILE=docker-compose.yml:compose.staging.yml
if [[ ${SENTINEL_TEST_POSTGRES:-0} == 1 ]]; then
  export COMPOSE_FILE="$COMPOSE_FILE:infrastructure/staging/postgres-test.yml"
fi

work=$(mktemp -d)
if [[ ${SENTINEL_TEST_POSTGRES:-0} == 1 ]]; then
  export SENTINEL_TEST_ADMIN_PASSWORD
  SENTINEL_TEST_ADMIN_PASSWORD=$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')
fi
cleanup() {
  local result=$?
  if (( result != 0 )); then docker compose logs --tail=30 >&2 || true; fi
  docker compose down --volumes --timeout 5 >/dev/null || true
  rm -r "$work"
}
trap cleanup EXIT

docker compose up --build --wait --wait-timeout 90
for attempt in {1..20}; do
  if docker compose cp edge:/data/caddy/pki/authorities/local/root.crt "$work/root.crt" 2>/dev/null &&
    curl -fsS --cacert "$work/root.crt" "https://localhost:$SENTINEL_HTTPS_PORT/api/v1/auth/config" >/dev/null; then
    break
  fi
  if (( attempt == 20 )); then exit 1; fi
  sleep 1
done

python3 - "$work/root.crt" <<'PY'
import json
import os
import secrets
import ssl
import subprocess
import sys
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

origin = f"https://localhost:{os.environ['SENTINEL_HTTPS_PORT']}"
tls = ssl.create_default_context(cafile=sys.argv[1])
email = "staging-smoke@example.test"
password = os.getenv("SENTINEL_TEST_ADMIN_PASSWORD")
if not password:
    password = secrets.token_urlsafe(24)
    subprocess.run(
        ["docker", "compose", "exec", "-T", "api", "/app/.venv/bin/python", "-m",
         "sentinel.provision", "--email", email, "--organization", "Staging Verification", "--password-stdin"],
        input=password+"\n", text=True, check=True,
    )


def call(path, body=None, headers=None, expected=200):
    base_headers = {"Content-Type": "application/json"}
    request = Request(origin+"/api/v1"+path,
                      data=json.dumps(body).encode() if body is not None else None,
                      headers={**base_headers, **(headers or {})})
    try:
        response = urlopen(request, context=tls, timeout=8)
    except HTTPError as exc:
        response = exc
    with response:
        assert response.status == expected, (path, response.status)
        assert response.headers.get("Strict-Transport-Security")
        return json.load(response)


assert call("/auth/config") == {"demo": False, "registration": False}
credentials = {"email":email, "password":password}
call("/auth/register", {**credentials,"organization":"Uninvited"}, expected=403)
call("/organizations", headers={"Authorization":"Bearer local-demo"}, expected=401)
admin = {"Authorization":"Bearer "+call("/auth/login",credentials)["access_token"]}
key = call("/api-keys", {"name":"Staging verification collector"}, admin, expected=201)
collector = {"X-API-Key":key["key"],"Idempotency-Key":"staging-verification"}
event = {"event_id":"staging-verification", "source":"linux_auth", "event_type":"privilege_change",
         "asset":{"hostname":"staging-test-host"},"actor":{"source_ip":"192.0.2.40"}}
job = call("/events/jobs", {"events":[event]}, collector, expected=202)
for _ in range(30):
    status = call("/events/jobs/"+job["id"], headers=collector)
    if status["status"] == "completed":
        break
    if status["status"] == "failed":
        raise RuntimeError("Staging ingestion job failed")
    time.sleep(0.25)
else:
    raise RuntimeError("Staging ingestion job exceeded the test deadline")
assert call("/analytics/overview?hours=24", headers=admin)["events"] == 1
assert call("/events/search?q=staging-test-host", headers=admin)[0]["id"] == event["event_id"]
assert call("/models", headers=admin)["training_windows"] > 0
assert len(call("/alerts?severity=critical", headers=admin)) == 1
incident, = call("/incidents?severity=critical&q=staging-test-host", headers=admin)
report = call("/incidents/"+incident["id"]+"/investigate", {}, admin)["report"]
assert report["evidence"][0]["id"] == event["event_id"]
if os.getenv("SENTINEL_TEST_POSTGRES") == "1":
    subprocess.run(["docker","compose","restart","api"],check=True)
    subprocess.run(["docker","compose","up","--no-build","--wait","--wait-timeout","45"],check=True)
    assert call("/events/"+event["event_id"],headers=admin)["id"] == event["event_id"]
    print("PostgreSQL retained the event and session across an API restart.")
print("HTTPS staging verified: closed signup, private login, collector queue, incident and verified evidence.")
PY
