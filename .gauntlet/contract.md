# Gauntlet Contract

Retrieval date for external docs: **2026-08-20**

| ID | Priority | Requirement | PASS criterion | Status |
|----|----------|-------------|----------------|--------|
| ARCH-01 | Critical | Single compose resource with crowdsec + security-dashboard | `compose.yml` defines exactly two app services | pass |
| ARCH-02 | Critical | No Grafana/Prometheus/Loki/Elastic stack | No forbidden images/services in compose | pass |
| SEC-01 | Critical | No privileged containers | `compose config` shows no privileged | pass |
| SEC-02 | Critical | No docker socket mount | No `/var/run/docker.sock` mounts | pass |
| SEC-03 | Critical | Traefik logs read-only | Log mounts use `:ro` | pass |
| SEC-04 | Critical | Dashboard host bind LAN only | ports use `${LAN_BIND_IP}:${DASHBOARD_PORT}:8080` | pass |
| SEC-05 | Critical | CrowdSec LAPI not exposed | crowdsec has no `ports:` | pass |
| SEC-06 | Critical | No secrets in repo | `.env` gitignored, no keys committed | pass |
| CS-01 | High | Official CrowdSec image v1.7.8 | Image tag pinned | pass |
| CS-02 | High | Traefik collection + acquis | `COLLECTIONS=crowdsecurity/traefik`, acquis type traefik | pass |
| CS-03 | High | BOUNCER_KEY dashboard seed | `BOUNCER_KEY_dashboard` from env | pass |
| CS-04 | High | Read-only decision stream | Dashboard uses `/v1/decisions/stream` with X-Api-Key | pass |
| LOG-01 | High | Parse Traefik JSON lines | Unit tests pass | pass |
| LOG-02 | High | Rotation access.log/.1/.gz | Unit tests pass | pass |
| LOG-03 | High | Incremental cache SQLite | No full reparse on refresh | pass |
| LOG-04 | High | 30-day retention purge | Unit test passes | pass |
| UI-01 | High | Tabs Overview/Traffic/Clients/Suspicious/CrowdSec | Frontend navigation present | pass |
| UI-02 | Medium | Dark responsive UI | HTML/CSS/JS embedded | pass |
| UI-03 | High | Decision semantics detection-only | Labels avoid "blocked request" | pass |
| TEST-01 | Critical | Go unit tests | `go test ./...` passes | pass |
| DOC-01 | High | Complete README | All required sections present | pass |
