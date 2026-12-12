#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
temporary=$(mktemp -d)
api_port=${SENTINEL_TEST_API_PORT:-8000}
web_port=${SENTINEL_TEST_WEB_PORT:-3000}
export SENTINEL_API_URL="http://127.0.0.1:$api_port"
export SENTINEL_WEB_ORIGIN="http://127.0.0.1:$web_port"
export NEXT_TELEMETRY_DISABLED=1

cleanup() {
  if [[ -n ${web_pid:-} ]]; then kill "$web_pid" 2>/dev/null || true; fi
  if [[ -n ${api_pid:-} ]]; then kill "$api_pid" 2>/dev/null || true; fi
  rm -r "$temporary"
}
trap cleanup EXIT

(cd "$root/apps/api" && SENTINEL_DEMO=1 SENTINEL_DB="$temporary/test.db" \
  exec .venv/bin/python -m uvicorn sentinel.main:app --host 127.0.0.1 --port "$api_port") >"$temporary/api.log" 2>&1 &
api_pid=$!
(cd "$root/apps/web" && cp -a .next/static .next/standalone/.next/ && \
  HOSTNAME=127.0.0.1 PORT="$web_port" exec node .next/standalone/server.js) >"$temporary/web.log" 2>&1 &
web_pid=$!

for attempt in {1..40}; do
  if curl -fsS "$SENTINEL_API_URL/ready" >/dev/null 2>&1 && curl -fsS "$SENTINEL_WEB_ORIGIN" >/dev/null 2>&1; then
    break
  fi
  if [[ $attempt -eq 40 ]]; then cat "$temporary/api.log" "$temporary/web.log"; exit 1; fi
  sleep 0.25
done

if ! (cd "$root/apps/web" && npm run test:e2e); then
  cat "$temporary/api.log" "$temporary/web.log"
  exit 1
fi
