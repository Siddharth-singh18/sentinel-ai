# API

Versioned API routes use `/api/v1`. For local development use the direct API on port 8000 or the same-origin console proxy on port 3000. Direct API Swagger is at `/docs`. Use `Authorization: Bearer <access_token>` for users, `X-API-Key` for ingestion collectors, and `Bearer local-demo` only when demo mode is enabled.

| Area | Routes |
| --- | --- |
| Identity | `POST /auth/register`, `POST /auth/login`, `POST /auth/refresh`, `POST /auth/logout`, `GET /organizations`, `POST /members` |
| Telemetry | `POST /events/ingest`, `POST /events/batch`, `POST /events/import`, `POST /events/jobs`, `GET /events/jobs/{id}`, `GET /events/search`, `GET /events/{id}` |
| SOC | `GET/POST /assets`, `GET/POST /rules`, `PUT /rules/{id}`, `GET /alerts`, `GET /stream/alerts` |
| Cases | `GET /incidents`, `GET/PATCH /incidents/{id}`, `POST /incidents/{id}/investigate`, `POST /actions/{id}/approve`, `POST /actions/{id}/reject` |
| Knowledge | `GET/POST /indicators`, `DELETE /indicators/{id}`, `GET/POST /knowledge/documents`, `POST /copilot/chat` |
| Operations | `GET /models`, `GET /analytics/overview`, `GET /audit`, `GET/POST /api-keys`, `DELETE /api-keys/{id}` |

## Ingest a synthetic event

```bash
curl -fsS http://localhost:3000/api/v1/events/ingest \
  -H 'Authorization: Bearer local-demo' \
  -H 'Content-Type: application/json' \
  -d '{
    "event_id":"demo-privilege-001",
    "source":"linux_auth",
    "event_type":"privilege_change",
    "severity":"high",
    "asset":{"hostname":"lab-auth"},
    "actor":{"username":"lab-user","source_ip":"192.0.2.42"}
  }'
```

Timestamps default to ingestion time. Supply RFC 3339 with a timezone for historical events. `POST /events/batch` accepts up to 500 events in `{"events":[...]}`. Pass a stable `event_id` for delivery retries. For asynchronous ingestion, submit the same batch shape to `/events/jobs` with an `Idempotency-Key` header and poll `/events/jobs/{id}`. Use a new idempotency key for different input.

Import accepts `{"format":"json|csv|linux_auth","content":"…"}`. CSV requires `source,event_type,hostname` and supports `timestamp,username,source_ip,severity,event_id`. The SSH adapter expects lines like `2026-12-12T10:30:00Z lab-auth sshd[123]: Failed password for lab-user from 192.0.2.42 port 42000 ssh2`.

Event, alert, and incident list endpoints accept `limit`, `offset`, and an optional `severity`. Event and incident search also accept `q`. Alert SSE includes event cursors. Reconnect with the last cursor in the `Last-Event-ID` header to resume.
