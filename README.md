# Sentinel AI

Sentinel AI is a security operations console for authorized telemetry, rule-based detections, incident investigations, and human-reviewed response simulation. It ships with a synthetic SOC workspace and supports isolated private workspaces.

## Launch the demo

Requires Docker with Compose. From the repository root:

```bash
SENTINEL_DEMO=1 docker compose up --build
```

Open [http://localhost:3000](http://localhost:3000). The demo opens as an administrator of the synthetic workspace. The app binds to loopback through Compose and stores data in a named volume.

1. Open an incident on **Overview**. Select **Run investigation** and inspect a cited event, the alert timeline, and matching playbooks.
2. Review the preservation proposal and select **Approve simulation**. Check **Audit Log** for the recorded decision.
3. Open **Live Events** to import telemetry, or create an ingestion-only API key under **Settings**. **Threat Intel** supports a workspace-owned source-address watchlist.
4. Ask **AI Copilot** for authentication triage, privilege review, or evidence handling. Each answer cites workspace passages.

For a private workspace, run `docker compose up --build` with the default `SENTINEL_DEMO=0` and register an account.

## Local development

Use Node.js 22+, Python 3.12, and uv. Start each service in its own terminal.

```bash
cd apps/api
uv sync --locked --python 3.12
SENTINEL_DEMO=1 uv run --no-sync python -m uvicorn sentinel.main:app --host 127.0.0.1 --port 8000
```

```bash
cd apps/api
SENTINEL_DEMO=1 uv run --no-sync python -m sentinel.worker
```

```bash
cd apps/web
npm ci
npm run dev -- --hostname 127.0.0.1
```

Set `SENTINEL_API_URL` on the web server if the API runs on a different port. The web app proxies versioned requests and alert streams to FastAPI. Local Swagger is at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs).

## Verify

```bash
(cd apps/api && uv run --no-sync python -m unittest discover -s tests -v)
(cd apps/web && npm run typecheck && npm run build && npx playwright install chromium)
./scripts/verify-browser.sh
docker compose config --quiet
```

The browser test uses an isolated database. It exercises the dashboard, streaming connection, telemetry import and search, incident evidence, approval simulation, Copilot citations, and mobile navigation.

## Scope

This release implements a **single-node, end-to-end SOC** based on the [blueprint](SentinelAI_Master_Blueprint.pdf). It uses SQLite WAL locally and supports PostgreSQL for hosted telemetry, application state, and the durable ingestion queue. Copilot retrieves tenant-scoped passages and can use an optional model to rerank them. The ML page computes a time-split statistical anomaly baseline. Response execution is simulated.

Redis, external search and object storage, trained ML/DL models and a model registry, vector embeddings, LangGraph, and multi-node cloud deployment remain blueprint milestones. The proposed throughput, retrieval, and latency targets require benchmarks before making production claims.

- [Architecture and security boundaries](docs/ARCHITECTURE.md)
- [API and integration examples](docs/API_SPEC.md)
- [Operations and recovery](docs/OPERATIONS.md)
- [Private HTTPS staging](docs/STAGING.md)
- [Free hosting on Vercel, Render, and Neon](docs/FREE_HOSTING.md)
