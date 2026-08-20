# Gauntlet Evidence

Date: 2026-08-20

## CrowdSec diagnosis (LAPI + Metrics errors)

### Root cause: CrowdSec LAPI Error

**Empty `CROWDSEC_DASHBOARD_API_KEY`.** There is no `.env` file in the repo (only `.env.example` with an empty value). Docker Compose warns: `The "CROWDSEC_DASHBOARD_API_KEY" variable is not set. Defaulting to a blank string.` Both `BOUNCER_KEY_dashboard` (CrowdSec container) and `CROWDSEC_DASHBOARD_API_KEY` (dashboard container) resolve to empty, so:

1. CrowdSec does not seed a usable bouncer key for `dashboard`.
2. The dashboard client calls `GET http://crowdsec:8080/v1/decisions/stream` without a valid `X-Api-Key` header → **403 Unauthorized** (or connection errors if LAPI is still starting).

**Fix:** Set a strong shared key in Coolify/.env (`openssl rand -hex 32`) for `CROWDSEC_DASHBOARD_API_KEY`. The dashboard now returns an explicit error: `missing CROWDSEC_DASHBOARD_API_KEY (must match BOUNCER_KEY_dashboard in compose)`.

### Root cause: CrowdSec Metrics Error

**Prometheus endpoint bound to localhost inside the CrowdSec container.** By default CrowdSec exposes metrics on `127.0.0.1:6060`. The dashboard reaches CrowdSec via the Docker network hostname `crowdsec`, so `http://crowdsec:6060/metrics` gets **connection refused** because nothing listens on the container's bridge interface.

**Fix:** Added `crowdsec/config.yaml.local` mounted as `/etc/crowdsec/config.yaml.local` with:

```yaml
prometheus:
  enabled: true
  listen_addr: 0.0.0.0
  listen_port: 6060
```

No host ports are published; metrics remain internal to the `security-monitoring` network.

### What changed in code

- `dashboard/internal/crowdsec/client.go` — clearer errors, API key validation, improved Prometheus parsing, JSON tags on metrics
- `dashboard/internal/ingest/engine.go` — separate LAPI/metrics health, error strings, last-OK timestamps, cached metrics in `/api/status`
- `compose.yml` — mount `config.yaml.local` for CrowdSec prometheus bind
- `/api/requests`, `/api/status-codes`, `/api/hosts/:host`, `/api/paths/:path` — new drilldown APIs
- Frontend request explorer, clickable KPIs/status pills, URL hash navigation

## Tests

```bash
cd dashboard && docker run --rm -v "$PWD:/src" -w /src golang:1.23-alpine sh -c 'go test ./... -count=1'
# ok: internal/analytics, internal/crowdsec, internal/logs

go build ./...  # EXIT:0
go vet ./...    # EXIT:0
```

## Docker compose validate

```bash
docker compose config  # valid (warns when CROWDSEC_DASHBOARD_API_KEY unset locally)
```

## Requirement mapping

| ID | Evidence |
|----|----------|
| CS-01–04 | API key mismatch documented; prometheus bind fix; status API shows errors |
| LOG-01–04 | duration_ms migration; parser already reads Traefik Duration |
| TEST-01 | go test ./... PASS (analytics, crowdsec, logs) |
| UI-01–03 | Request explorer, drilldowns, detection-only enforcement note |
