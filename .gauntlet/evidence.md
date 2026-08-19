# Gauntlet Evidence

Date: 2026-08-20

## Tests

```bash
cd dashboard && docker run --rm -v "$PWD:/src" -w /src golang:1.23-alpine sh -c 'go test ./... -count=1'
# ok: internal/analytics, internal/crowdsec, internal/logs
```

## Security gates

```bash
bash .gauntlet/check-security.sh
# PASS: security gates
```

## Docker build

```bash
docker compose build security-dashboard
# Successfully tagged network_monitoring-security-dashboard:latest
```

## Integration (local test fixtures)

```bash
LAN_BIND_IP=127.0.0.1 DASHBOARD_PORT=7890 \
CROWDSEC_DASHBOARD_API_KEY=integrationtestkey123456 \
TRAEFIK_LOGS_PATH=./dashboard/internal/logs/testdata \
docker compose up -d
```

Results:
- `curl http://127.0.0.1:7890/health` → `status: degraded` initially, then healthy components after CS sync
- `curl http://127.0.0.1:7890/api/overview?range=30d` → `total_requests: 5`, `suspicious_requests: 2`
- `docker stats --no-stream`: crowdsec **48.25 MiB**, security-dashboard **7.83 MiB** (~56 MiB total)
- `cscli bouncers list` → bouncer `dashboard` registered with api-key auth

## Requirement mapping

| ID | Evidence |
|----|----------|
| ARCH-01 | compose.yml: crowdsec + security-dashboard |
| SEC-01–06 | check-security.sh PASS |
| CS-01–04 | v1.7.8 image, traefik collection, bouncer list, stream client in code |
| LOG-01–04 | parser_test.go, service_test.go retention |
| TEST-01 | go test ./... PASS |
| UI-01–03 | web/index.html tabs, detection-only labels in API |
