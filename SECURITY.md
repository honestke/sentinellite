# Security

## Reporting a vulnerability

Please use a private GitHub security advisory ("Report a vulnerability") rather than
a public issue. Expect a reply within 3 working days.

## Controls

| Area | Control | Where |
|---|---|---|
| Transport | TLS 1.2+ for ingest and syslog; optional mutual TLS (`client_ca`); agents refuse plain HTTP except to localhost | `cmd/sentinel`, `agent` |
| Authentication | 256-bit `slk_` tokens per source, stored as SHA-256 and looked up by hash. Separate admin token for the alerts API; source tokens cannot read alerts | `server` |
| Source integrity | Each event's `source` comes from the authenticated token, not from the log content | `server.ingest` |
| Network devices | Syslog accepted only from `allow_cidrs`; connection cap; idle timeout | `SyslogListener` |
| Input limits | 10 MB per request after decompression (gzip bombs), 16 KB lines, 20,000 lines per request, 16 KB headers, read and write timeouts | `server` |
| Flooding | Token-bucket rate limit per source; bounded queue with 503 and `Retry-After`; TCP backpressure for syslog | `server`, `pipeline` |
| Detection state | Groups per rule capped, with amortised eviction; idle state swept; future timestamps clamped | `rules/engine.go` |
| Rule safety | RE2 regexes (linear time, no ReDoS), length-capped; strict YAML; catch-all rules refused | `rules` |
| Data minimisation | Passwords, tokens, keys, JWTs, Luhn-valid card numbers, Kenyan phone numbers, emails and sensitive field names masked before storage | `mask` |
| Storage | Inserts as JSONEachRow data, never SQL strings; credentials sent in headers, never URLs; retention TTL | `store` |
| Database access | Server user: CREATE TABLE/SELECT/INSERT on `sentinel.*` only. Grafana user: read-only, 30 s, 2 GB, 100k-row limits. Built-in `default` user limited to localhost | `deploy/clickhouse/users.xml` |
| Alerts | HMAC-SHA256 signature with timestamp; https only; redirects not followed; 10 s timeout | `notify` |
| Runtime | Distroless non-root image. systemd units with no capabilities, `ProtectSystem=strict`, a syscall filter, `MemoryDenyWriteExecute`, and an agent that can only read `/var/log` | `Dockerfile`, `deploy/systemd` |
| Secrets at rest | Config files hold only hashes; secrets come from environment files (mode 0600) via Ansible Vault | `deploy/ansible` |
| Supply chain | Two direct dependencies; `govulncheck` and `staticcheck` in CI; Dependabot | CI |

## Operating it safely

- Put SentinelLite on its own host or VM, reachable only from the networks it collects from (the playbook configures ufw).
- Rotate source tokens when a host is rebuilt or decommissioned: remove its hash, and the token stops working.
- Send alerts to a channel people actually watch, and review `ssh-login-from-public-ip` and `account-created` against change records.
- The demo stack's certificates and `.env` are for trying it out only.
