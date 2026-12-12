# Private staging

Staging runs the web console, API, and ingestion worker behind Caddy. The web application, worker, and API stay on the Compose network. The HTTPS edge is the only service published to the host. Staging disables self-registration and demo access.

## Verify on this machine

```bash
./scripts/verify-staging.sh
```

The test uses an isolated Compose project and trusted local TLS certificate. It verifies registration and demo credential denial, administrator provisioning, collector authentication, durable ingestion, and incident evidence. It removes its test containers and volumes when finished.

## Deploy to a Docker host

Use a Docker Compose host with inbound ports 80 and 443 and a hostname resolving to that host. Clone the repository and set the hostname in an environment file or the shell. Caddy issues a certificate for the public hostname and stores certificate material in its own volume.

```bash
export SENTINEL_DOMAIN=staging.example.com
docker compose --project-name sentinel-staging -f docker-compose.yml -f compose.staging.yml up --build --wait

docker compose --project-name sentinel-staging -f docker-compose.yml -f compose.staging.yml exec api \
  /app/.venv/bin/python -m sentinel.provision --email admin@example.com --organization "Sentinel Staging"
```

The provisioning command prompts for the password. Sign in over HTTPS, open Settings, and create a collector key. Send a synthetic event with that key using [the API examples](API_SPEC.md), then verify the incident and evidence in the dashboard. Limit incoming access to your team or VPN where feasible. Back up the database volume before updates and retain the same Compose project name between releases.
