# Free-tier portfolio deployment

Host the console on **Vercel Hobby**, the API on **Render Free**, and the database on a **Neon Free PostgreSQL project**. Use the provider subdomains. SQLite is still the local default. Render's free web filesystem is ephemeral, and its free PostgreSQL service expires after 30 days. Use this setup for synthetic portfolio telemetry within provider quotas. [Render Free limits](https://render.com/docs/free) · [Vercel Hobby](https://vercel.com/docs/plans/hobby)

## 1. Create PostgreSQL

Create a Free project in Neon and copy the PostgreSQL connection URI from the connection dialog. Use the issued TLS-enabled URI, including its query parameters. Set it only on Render as `SENTINEL_DATABASE_URL`. The hosted deployment starts a fresh workspace. Existing localhost data stays in its local database. [Neon connection guide](https://neon.com/docs/connect/connect-from-any-app)

## 2. Deploy the API

In Render, create a **Blueprint** from the Sentinel AI GitHub repository and confirm the service is on the **Free** plan. The root `render.yaml` defines one Docker web service and no paid worker or database. Enter these values in Render's dashboard:

| Variable | Value |
| --- | --- |
| `SENTINEL_DATABASE_URL` | The Neon connection URI |
| `SENTINEL_ADMIN_EMAIL` | Email to use to sign in |
| `SENTINEL_ADMIN_PASSWORD` | A new password of at least 12 characters |

Wait for the service to deploy, then open its `https://<service>.onrender.com/ready` URL. Expect `{"status":"ready"}`. Save the Render origin. Startup provisions the administrator once. After confirming login, remove both bootstrap variables from Render to clear the initial credentials from the service configuration. Changing those variables does not reset an existing account's password. [Render Blueprint reference](https://render.com/docs/blueprint-spec)

## 3. Deploy the console

In Vercel, import the same repository. Select **Next.js**, set **Root Directory** to `apps/web`, and use a personal Hobby project. Set:

| Variable | Value |
| --- | --- |
| `SENTINEL_API_URL` | `https://<service>.onrender.com` |
| `NEXT_PUBLIC_SENTINEL_ALERT_STREAM` | `0` |

Deploy and use the resulting `*.vercel.app` URL. Requests go through the same-origin API proxy. The hosted UI polls for updates. Render may take roughly a minute to start after inactivity, so open its readiness URL first if the console initially reports that the API is unavailable. [Render cold starts](https://render.com/docs/free#spinning-down-on-idle)

## 4. Verify the hosted workflow

Sign in at the Vercel URL. In **Settings**, create a collector key. Enter the key at the prompt and use the Render origin in this test:

```bash
read -rs SENTINEL_COLLECTOR_KEY
curl -fsS https://your-service.onrender.com/api/v1/events/ingest \
  -H "X-API-Key: $SENTINEL_COLLECTOR_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"event_id":"hosted-smoke-1","source":"linux_auth","event_type":"privilege_change","asset":{"hostname":"hosted-lab"}}'
unset SENTINEL_COLLECTOR_KEY
```

The event should create an incident in **Incidents**. Run an investigation to check the event citation. Use a new event ID if you repeat the test.

Synchronous ingestion completes inside the request. Queued ingestion on Render runs in the API process after enqueue or status polling. A separate process is unnecessary for this deployment profile. Collectors should continue polling queued jobs after a cold start or temporary failure. PostgreSQL retains queued jobs across restarts. Compose can still run the dedicated worker for deployments that need continuous processing.

Run `SENTINEL_TEST_POSTGRES=1 ./scripts/verify-staging.sh` to verify the PostgreSQL path with a disposable local database and a trusted local TLS certificate.
