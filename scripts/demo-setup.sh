#!/usr/bin/env bash
# Generates .env (passwords, tokens and their hashes) and a demo TLS CA and server
# certificate in deploy/tls/. Local demo only: never reuse these in production.
set -euo pipefail
cd "$(dirname "$0")/.."
rand() { openssl rand -hex "$1"; }
sha() { printf '%s' "$1" | sha256sum | cut -d' ' -f1; }

agent_token="slk_$(rand 32)"
admin_token="slk_$(rand 32)"
cat > .env <<ENV
SENTINEL_CLICKHOUSE_PASSWORD=$(rand 16)
GRAFANA_CLICKHOUSE_PASSWORD=$(rand 16)
GRAFANA_ADMIN_PASSWORD=$(rand 12)
SENTINEL_AGENT_TOKEN=$agent_token
AGENT_TOKEN_SHA256=$(sha "$agent_token")
SENTINEL_ADMIN_TOKEN=$admin_token
ADMIN_TOKEN_SHA256=$(sha "$admin_token")
ENV
chmod 600 .env

mkdir -p deploy/tls && cd deploy/tls
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
  -keyout ca.key -out ca.crt -subj "/CN=SentinelLite demo CA" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout server.key -out server.csr -subj "/CN=sentinel" 2>/dev/null
printf 'subjectAltName=DNS:sentinel,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > ext.cnf
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 \
  -extfile ext.cnf -out server.crt 2>/dev/null
rm -f server.csr ext.cnf ca.srl ca.key
# The container runs as an unprivileged user that must read the key (demo only).
chmod 644 server.key
echo "Wrote .env and deploy/tls/. Grafana: http://localhost:3000 (admin / GRAFANA_ADMIN_PASSWORD in .env)"
