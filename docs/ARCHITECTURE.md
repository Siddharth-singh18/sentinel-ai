# Architecture

```mermaid
flowchart LR
  Analyst[Analyst browser] --> Web[Next.js console and API proxy]
  Web --> API[FastAPI]
  Collector[Authorized collector] --> API
  API --> DB[(SQLite WAL or PostgreSQL)]
  Worker[Durable ingestion worker] --> DB
  API -->|Tenant alert SSE| Web
  API -. optional passage ranking .-> Model[Configured model endpoint]
```

FastAPI resolves tenant and role from an opaque session or an ingestion-only API key. Passwords use per-user salted scrypt. Access tokens expire after 15 minutes and refresh tokens rotate on use. The admin can provision analysts, managers, or viewers. Tenant scope is enforced in queries and tested across two organizations. The persistence layer uses application-scoped queries and foreign keys. SQLite handles local storage. PostgreSQL supports hosted storage through the same transaction boundaries, with a database advisory lock serializing writes.

Synchronous ingestion stores a validated batch and its resulting alerts in one transaction. Deferred ingestion acknowledges only after the job is persisted. Its worker commits events and job completion together. A rolled-back attempt leaves the job available for retry. Failed jobs remain inspectable. Event IDs deduplicate delivery within a workspace and deferred jobs additionally use request-level idempotency keys.

The rule engine evaluates event-time windows against a single asset, username, and source IP. It evaluates late arrivals against affected windows and suppresses repeats. A local IPv4/IPv6 watchlist adds a separate source-address detection. Related alerts on the same host within 30 minutes contribute to an incident. Alert evidence retains event IDs.

An investigation reads scoped incident alerts, verifies event references, checks the tenant watchlist, and retrieves relevant playbook passages. It records evidence, uncertainty, and a step trace. A manager or admin approves a stored proposal whose incident, target, kind, tenant, and expiry are already bound. Approval is idempotent and the result is recorded in an append-only audit table. The preservation action produces a simulation record.

The anomaly baseline trains on the older part of a 24-hour event history and scores the most recent two hours in ten-minute windows. This is an unsupervised volume signal for analyst review. Copilot ranks tenant documents via lexical retrieval and returns exact source passages. An optional configured model can reorder those passages, with fallback to lexical ranking and the same citations. The model receives only the question and retrieved passages, has no callable tools, and cannot approve actions.

## Trust boundaries

- Enable demo access only on a trusted local machine. Compose disables it by default.
- Browser sessions are stored per tab. Serve the web application through a TLS edge and limit scripts and same-origin access. Keep the API on a private network. Apply edge connection limits and request-rate controls for public access.
- API keys are displayed once and stored as hashes. Remove unused keys and keep original credentials outside the application database.
- Treat stored events and documents as untrusted workspace data. Scope the optional model endpoint to an approved provider and pass only data authorized for that provider.
- Audit records are append-only at the application database layer. Host administrators still control the underlying file. Enforce backup access and retention at the host.
