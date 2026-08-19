#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

fail() { echo "FAIL: $1"; exit 1; }

grep -q '^\.env$' .gitignore || fail ".env not in .gitignore"
grep -q 'CROWDSEC_DASHBOARD_API_KEY=' .env.example || fail ".env.example missing API key placeholder"

# No secrets committed
if git grep -E 'BOUNCER_KEY_dashboard=[a-zA-Z0-9]{8,}' 2>/dev/null; then
  fail "hardcoded bouncer key found"
fi

CFG=$(LAN_BIND_IP=192.168.178.125 DASHBOARD_PORT=7890 CROWDSEC_DASHBOARD_API_KEY=placeholder docker compose config)

echo "$CFG" | grep -q '192.168.178.125:7890:8080\|host_ip: 192.168.178.125' || fail "dashboard not bound to LAN IP"
echo "$CFG" | grep -q 'published: "7890"\|192.168.178.125:7890' || fail "dashboard port 7890 missing"
echo "$CFG" | grep -q '/logs:ro\|target: /logs' || fail "logs mount missing"
echo "$CFG" | grep -q 'read_only: true\|/logs:ro' || fail "logs not read-only"
echo "$CFG" | grep -q 'crowdsecurity/crowdsec:v1.7.8' || fail "crowdsec image tag"

if echo "$CFG" | awk '/^  crowdsec:/{s=1} s&&/^  [a-zA-Z0-9_.-]+:/{if($1!="crowdsec:") exit} s&&/^[[:space:]]+ports:/{found=1} END{exit !found}' ; then
  fail "crowdsec exposes ports"
fi

if echo "$CFG" | grep -qi 'privileged: true'; then fail "privileged container"; fi
if echo "$CFG" | grep -q 'docker.sock'; then fail "docker socket mount"; fi
if echo "$CFG" | grep -qE '0\.0\.0\.0:7890:8080'; then fail "dashboard bound to 0.0.0.0"; fi

for img in grafana prometheus loki elasticsearch opensearch influxdb clickhouse metabase goaccess; do
  if echo "$CFG" | grep -qi "$img"; then fail "forbidden image: $img"; fi
done

echo "PASS: security gates"
