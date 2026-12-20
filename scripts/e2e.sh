#!/usr/bin/env bash
# Checks a running demo stack end to end.
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; source .env; set +a
ch() { docker compose exec -T clickhouse clickhouse-client --database sentinel --query "$1"; }
CA=deploy/tls/ca.crt

for i in $(seq 1 30); do
  alerts=$(curl -fsS --cacert "$CA" https://localhost:8443/v1/alerts -H "Authorization: Bearer $SENTINEL_ADMIN_TOKEN" || true)
  if echo "$alerts" | jq -e '[.alerts[].rule_id] | (index("ssh-brute-force") and index("web-sensitive-file-probe") and index("mpesa-callback-failures"))' >/dev/null 2>&1; then
    break
  fi
  sleep 3
done
echo "$alerts" | jq -r '.alerts[] | "\(.severity)\t\(.rule_id)\t\(.group)"' | sort -u
for rule in ssh-brute-force ssh-password-spray web-sensitive-file-probe mpesa-callback-failures; do
  echo "$alerts" | jq -e --arg r "$rule" '[.alerts[].rule_id] | index($r)' >/dev/null || { echo "FAIL: no $rule alert"; exit 1; }
  echo "ok: $rule detected"
done

code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$CA" https://localhost:8443/v1/ingest -H "Authorization: Bearer slk_forged" -d x)
check() { if eval "$1"; then echo "ok: $2"; else echo "FAIL: $2"; exit 1; fi; }
check '[ "$code" = 401 ]' "forged token refused"
code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$CA" https://localhost:8443/v1/alerts -H "Authorization: Bearer $SENTINEL_AGENT_TOKEN")
check '[ "$code" = 401 ]' "agent token cannot read alerts"

events=$(ch "SELECT count() FROM events")
check '[ "$events" -gt 100 ]' "$events events stored in ClickHouse"
leaks=$(ch "SELECT count() FROM events WHERE message LIKE '%hunter2%' OR has(mapValues(fields), 'hunter2') OR match(message, '07[0-9]{8}')")
check '[ "$leaks" = 0 ]' "passwords and phone numbers masked before storage ($leaks leaks)"
ttl=$(ch "SELECT engine_full FROM system.tables WHERE database = 'sentinel' AND name = 'events'")
check 'echo "$ttl" | grep -q "TTL"' "retention TTL in place"
denied=$(docker compose exec -T clickhouse clickhouse-client --user grafana --password "$GRAFANA_CLICKHOUSE_PASSWORD" \
  --query "DROP TABLE sentinel.events" 2>&1 || true)
check 'echo "$denied" | grep -qiE "readonly|not enough privileges|ACCESS_DENIED"' "Grafana's ClickHouse user is read-only"
check "curl -fsS localhost:3000/api/health | jq -e '.database == \"ok\"' >/dev/null" "Grafana up"
echo "all end-to-end checks passed"
