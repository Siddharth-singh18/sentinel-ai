#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

export SENTINEL_DOMAIN=localhost SENTINEL_BIND=127.0.0.1
export SENTINEL_HTTP_PORT=${SENTINEL_STAGING_TEST_HTTP_PORT:-18080}
export SENTINEL_HTTPS_PORT=${SENTINEL_STAGING_TEST_HTTPS_PORT:-18443}
export COMPOSE_PROJECT_NAME="sentinel-staging-test-$$"
export COMPOSE_FILE=docker-compose.yml:compose.staging.yml

work=$(mktemp -d)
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
        assert response.status == expected, (path, response.status, response.read(500))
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
incident, = call("/incidents", headers=admin)
report = call("/incidents/"+incident["id"]+"/investigate", {}, admin)["report"]
assert report["evidence"][0]["id"] == event["event_id"]
print("HTTPS staging verified: closed signup, private login, collector queue, incident and verified evidence.")
PY
