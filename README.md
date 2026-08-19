# Homeserver Security Monitoring

Lightweight Traefik traffic analytics and CrowdSec detection dashboard for a private Coolify homeserver. Two containers: **CrowdSec** (log analysis) and **security-dashboard** (Go + embedded SPA). No Grafana, Prometheus Server, or ELK stack.

## Architecture

```
Git repository
     │
     ▼
Coolify Docker Compose resource
     ├── crowdsec          (official image, internal LAPI :8080, metrics :6060)
     └── security-dashboard (LAN-only HTTP on host ${LAN_BIND_IP}:${DASHBOARD_PORT})
```

- Traefik access logs (JSON) mounted read-only from `/data/coolify/proxy/logs`
- CrowdSec LAPI is **not** exposed on the host or LAN
- Dashboard reads decisions via read-only bouncer API key (`X-Api-Key`)
- Phase 1: **detection only** — CrowdSec decisions are shown, not enforced in Traefik

## Resource usage

Expected steady-state (16 GB host, other apps running):

| Container | Expected RAM |
|-----------|--------------|
| crowdsec | ~80–150 MB |
| security-dashboard | ~30–80 MB |
| **Total** | **~110–230 MB** (well under 500 MB target) |

Measure after 10 minutes of operation:

```bash
docker stats crowdsec security-dashboard --no-stream
```

Methodology: run under normal Traefik log volume; average of 3 samples at 10s intervals.

## Prerequisites

- Debian Linux with Docker and Coolify
- Traefik JSON access logs at `/data/coolify/proxy/logs/access.log`
- LAN IP reachable (default `192.168.178.125`) or via WireGuard
- Private GitHub repo + Coolify deploy key

## Repository structure

```
.
├── compose.yml
├── .env.example
├── crowdsec/acquis.yaml
├── dashboard/          # Go API + embedded web UI
└── .gauntlet/          # Gauntlet loop evidence
```

## Configure `.env`

Copy `.env.example` to `.env` on the server (never commit `.env`):

```bash
cp .env.example .env
```

Generate a strong API key for the dashboard bouncer:

```bash
openssl rand -hex 32
```

Set in `.env`:

```dotenv
CROWDSEC_DASHBOARD_API_KEY=<your-generated-key>
```

Optional auth (recommended on shared LAN):

```bash
docker compose run --rm security-dashboard /app/dashboard hash-password 'your-secure-password'
# Put output in DASHBOARD_PASSWORD_HASH=
DASHBOARD_AUTH_ENABLED=true
```

## Deploy via Coolify

1. Push this repository to a **private** GitHub repo.
2. Add the repo deploy key in Coolify.
3. Create a **Docker Compose** resource pointing at `compose.yml`.
4. Set environment variables from `.env.example` in Coolify UI.
5. Ensure host path `/data/coolify/proxy/logs` exists (default `TRAEFIK_LOGS_PATH`).
6. Deploy — Coolify builds `security-dashboard` from `./dashboard/Dockerfile`; CrowdSec pulls `crowdsecurity/crowdsec:v1.7.8`.

## Open Dashboard

From LAN or WireGuard:

```
http://192.168.178.125:7890
```

Not exposed via Coolify domain or Traefik router. Host binding is restricted to `${LAN_BIND_IP}` in `compose.yml`.

## Configure CrowdSec

On first start the image installs `crowdsecurity/traefik` collection. Acquisition is defined in `crowdsec/acquis.yaml`:

```yaml
filenames:
  - /logs/access.log
  - /logs/access.log.*
labels:
  type: traefik
```

Bouncer registration via compose:

```yaml
BOUNCER_KEY_dashboard: ${CROWDSEC_DASHBOARD_API_KEY}
```

Verify inside container:

```bash
docker compose exec crowdsec cscli bouncers list
docker compose exec crowdsec cscli collections list
```

## Verify Traefik logs are being processed

```bash
docker compose logs crowdsec
docker compose exec crowdsec cscli metrics
docker compose exec crowdsec cscli metrics show acquisition parsers
```

Dashboard status bar shows **Traefik Logs: Healthy** when `/logs` is readable.

## Validate dashboard traffic data

1. Open **Overview** — KPI cards should show requests > 0 after traffic exists.
2. Switch range: `1h`, `24h`, `7d`, `30d`.
3. **Traffic** — hosts/domains match `RequestHost` in logs.
4. **Clients** — sortable IP table with risk indicators.
5. **Suspicious** — scanner paths (e.g. `/.env`) if present in logs.

## Validate CrowdSec decisions

1. Open **CrowdSec** tab.
2. Active decisions show IP, scenario, origin, remaining duration.
3. Label reads **CrowdSec Enforcement: Detection only** (Phase 1).
4. UI uses **CrowdSec decision** / **CrowdSec detected** — never “blocked request” without enforcement.

```bash
docker compose exec crowdsec cscli decisions list
docker compose exec crowdsec cscli alerts list
```

## Data retention

| Data | Retention |
|------|-----------|
| Traefik logs (host logrotate) | ~30 days (unchanged by this repo) |
| Dashboard SQLite cache | 30 days, rebuilt from logs if deleted |
| CrowdSec decision history (dashboard) | 30 days in local DB |
| CrowdSec alerts (engine) | Managed by CrowdSec defaults; review with `cscli` |

## Update procedure

1. Pull latest commit in Coolify (or `git pull` on server).
2. Redeploy compose resource.
3. Verify health:

```bash
docker compose ps
curl -s http://192.168.178.125:7890/health | jq .
```

## Backup

Named volumes:

- `crowdsec-config`, `crowdsec-data`, `dashboard-data`

```bash
docker run --rm -v dashboard-data:/data -v $(pwd):/backup alpine \
  tar czf /backup/dashboard-data.tgz -C /data .
```

Source of truth for traffic remains Traefik logs on the host.

## Troubleshooting

```bash
docker compose ps
docker compose logs crowdsec
docker compose logs security-dashboard
docker compose exec crowdsec cscli metrics
docker compose exec crowdsec cscli decisions list
docker compose exec crowdsec cscli alerts list
docker compose exec security-dashboard /app/dashboard healthcheck
```

| Symptom | Check |
|---------|-------|
| No traffic data | Log mount path, `access.log` JSON format, dashboard logs |
| CrowdSec LAPI error | `docker compose logs crowdsec`, API key match |
| Dashboard unreachable | `LAN_BIND_IP`, firewall, not using public DNS |
| Duplicate counts | Delete `dashboard-data` volume to rebuild cache from logs |

## Security Notes

- Dashboard bound on host to `${LAN_BIND_IP}` only — never `0.0.0.0:7890`
- CrowdSec LAPI has no published ports; reachable only on `security-monitoring` network
- Traefik logs mounted `:ro`; no Docker socket; `no-new-privileges:true`
- No external IP geolocation APIs; all data stays local
- CrowdSec may communicate with CrowdSec Central API for community blocklists (see [official docs](https://docs.crowdsec.net/)); disable in CrowdSec config if desired
- Optional HTTP Basic auth via `DASHBOARD_AUTH_ENABLED`

## Phase 2 – Enable CrowdSec enforcement in Coolify Traefik

**Do not enable until you accept blocking risk on production traffic.**

Phase 1 deliberately does **not** modify `/data/coolify/proxy/docker-compose.yml` or `/data/coolify/proxy/dynamic/`.

### Required components

1. **CrowdSec LAPI** (already running internally at `http://crowdsec:8080`)
2. **Traefik bouncer plugin or middleware** — e.g. official/community Traefik CrowdSec bouncer connecting to LAPI
3. **Bouncer API key** — register with `cscli bouncers add traefik-enforce` or `BOUNCER_KEY_traefik_enforce` env

### Connection

- Bouncer runs as sidecar or Coolify service on same Docker network as CrowdSec
- `CROWDSEC_LAPI_URL=http://crowdsec:8080`
- `CROWDSEC_BOUNCER_API_KEY=<key>`

### Traefik configuration (conceptual)

Add middleware to routers that should enforce bans (in dynamic config — **manual Coolify proxy change**):

```yaml
http:
  middlewares:
    crowdsec:
      plugin:
        bouncer:
          enabled: true
          crowdsecMode: stream
          crowdsecLapiHost: crowdsec:8080
          crowdsecLapiKey: <bouncer-key>
```

Exact plugin name depends on chosen bouncer; follow current bouncer README.

### Ban test

1. Trigger a test scenario or add manual decision: `cscli decisions add --ip 203.0.113.99 --duration 5m --reason test`
2. Confirm bouncer receives decision via stream
3. Request from test IP should receive 403/ban response **only after enforcement enabled**
4. Set `CROWDSEC_ENFORCEMENT_MODE=active` in dashboard `.env` for correct UI label

### Rollback

1. Remove CrowdSec middleware from Traefik dynamic config
2. Reload Traefik / redeploy Coolify proxy
3. Optional: `cscli decisions delete --all` for test decisions
4. Set `CROWDSEC_ENFORCEMENT_MODE=detection` in dashboard

---

**CrowdSec research (2026-08-20):**

- Image: `crowdsecurity/crowdsec:v1.7.8` ([Docker Hub](https://hub.docker.com/r/crowdsecurity/crowdsec))
- Traefik collection: `crowdsecurity/traefik`, acquis `type: traefik` ([Hub](https://app.crowdsec.net/hub/author/crowdsecurity/collections/traefik))
- Bouncer seed: `BOUNCER_KEY_<name>` ([docker README](https://github.com/crowdsecurity/crowdsec/blob/master/build/docker/README.md))
- Decisions stream: `GET /v1/decisions/stream?startup=true|false` with `X-Api-Key`
- Metrics: internal `http://crowdsec:6060/metrics` (Prometheus format, not exposed on host)
