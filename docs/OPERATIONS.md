# Operations and recovery

Compose runs a Next.js standalone web server, a FastAPI service, and an ingestion worker. Only the web port is published on localhost. API readiness checks the database schema. The browser proxy returns an explicit 502 when the API is unavailable.

## Backup and restore

Take a consistent snapshot with SQLite’s backup API. Export the snapshot to protected storage, then verify restore in an isolated volume.

```bash
docker compose exec api /app/.venv/bin/python -m sentinel.maintenance backup /data/snapshot.db
docker compose cp api:/data/snapshot.db ./sentinel-snapshot.db
```

For local restore, choose a new database path. Stop writers before switching to the restored database.

```bash
cd apps/api
SENTINEL_DB=/absolute/path/restored.db uv run --no-sync python -m sentinel.maintenance restore /absolute/path/sentinel-snapshot.db
```

Start the API and worker with the same `SENTINEL_DB` path. Backup and restore reject an existing target path.

## Operating modes

| Variable | Purpose |
| --- | --- |
| `SENTINEL_DEMO` | Set to `1` for synthetic data and the local demo credential. Compose defaults to `0`. |
| `SENTINEL_DB` | Database file path. Both API and worker use the same file. |
| `SENTINEL_API_URL` | Server-side upstream API origin. |
| `SENTINEL_WEB_PORT` | Local port published by Compose. |
| `SENTINEL_LLM_URL`, `SENTINEL_LLM_MODEL`, `SENTINEL_LLM_KEY` | Optional chat-completions-style passage reranker. Leave the endpoint and model blank for offline retrieval. |

The optional model receives a user query and up to four tenant-scoped passages. Enable it only when those passages may be shared with the configured provider. A timeout or invalid index response falls back to offline retrieval. Demo requests always use offline retrieval.

Unprocessed ingestion jobs survive restart. After three worker failures a job reports `failed` and keeps its payload for authorized investigation. Submit a new job key to retry work after correcting the cause. Apply retention and monitor disk growth for telemetry, snapshots, audit history, and jobs.

Keep this release single-node with a local filesystem for SQLite. Before a public rollout, validate TLS proxy and identity policy, dependency updates, restore procedures, retention, and load for the expected workload.
