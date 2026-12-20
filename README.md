# SentinelLite

**Security monitoring that a small IT team can run.** SentinelLite collects logs
from your servers, applications and network devices, and spots attacks as they
happen: SSH brute force, password spraying, web scanning, root logins, new accounts
and failing M-Pesa callbacks. It alerts you in Slack or Teams, and keeps 90 days of
searchable history in ClickHouse with Grafana dashboards.

It is a lightweight SIEM for companies that need to see attacks but cannot afford
Splunk or a full-time security operations centre: SACCOs, schools, e-commerce shops
and county offices.

| | |
|---|---|
| **Agent** | Single static Go binary. Follows files through log rotation, gzip over TLS, at-least-once delivery |
| **Server** | Go: authenticated HTTPS ingest, syslog over TCP/TLS for firewalls and switches, parsing, masking, streaming detection |
| **Storage** | ClickHouse: compressed columnar storage, bloom-filter indexes, automatic retention (TTL) |
| **Dashboards** | Grafana with a provisioned security overview and a read-only database user |
| **Deploy** | Docker Compose for a demo; **systemd units with full sandboxing and an Ansible playbook** for bare-metal or VMs |

![Pipeline: agents and devices → SentinelLite → ClickHouse → Grafana, webhooks](docs/pipeline.svg)

## Try it

```bash
./scripts/demo-setup.sh            # generates passwords, tokens and a demo TLS certificate
docker compose up --build          # ClickHouse, server, agent, a log generator with attacks, Grafana
./scripts/e2e.sh                   # checks that the attacks were detected and secrets masked
```

Open Grafana at http://localhost:3000 (user `admin`, password `GRAFANA_ADMIN_PASSWORD`
in `.env`). Alerts are also listed by the API:

```bash
curl --cacert deploy/tls/ca.crt https://localhost:8443/v1/alerts -H "Authorization: Bearer $SENTINEL_ADMIN_TOKEN"
```

## Detections

| Rule | Fires when | Severity | MITRE ATT&CK |
|---|---|---|---|
| `ssh-brute-force` | ≥10 failed SSH logins from one IP in 5 min | high | T1110.001 |
| `ssh-password-spray` | ≥6 different usernames tried from one IP in 10 min | high | T1110.003 |
| `ssh-root-login` | root logs in over SSH | high | T1078.003 |
| `ssh-login-from-public-ip` | successful SSH login from outside private ranges | medium | T1133 |
| `sudo-auth-failures` | ≥3 sudo password failures by one user in 10 min | medium | T1548.003 |
| `sudo-shell` | sudo used to open a root shell | medium | T1548.003 |
| `account-created` | a new local account is created | medium | T1136.001 |
| `web-sensitive-file-probe` | requests for `.env`, `.git/`, backups, path traversal | medium | T1595.003 |
| `web-scanner` | ≥40 different missing pages from one IP in 2 min | low | T1595.002 |
| `web-login-brute-force` | ≥20 rejected login requests from one IP in 5 min | high | T1110 |
| `mpesa-callback-failures` | ≥20 failed M-Pesa callbacks for one app in 10 min | high | |
| `error-spike` | ≥200 errors from one app on one host in 5 min | medium | |

Each alert is raised once and then suppressed for a time per group, so a running
attack doesn't flood you. Add your own rules as YAML in the rules directory:

```yaml
id: payroll-export
title: Payroll exported outside working hours
severity: high
where:
  - { field: path, regex: '^/payroll/export' }
  - { field: src_ip, not_cidr: [10.0.0.0/8] }
threshold: { count: 3, window: 1h, group_by: [user] }
suppress: 4h
```

Operators: `equals`, `in`, `regex`, `cidr`, `not_cidr`, `gt`, `exists`, each with
optional `not: true`. A threshold can count events, or distinct values of a field
(`distinct: user`). Rules are checked when they load: an unknown key, a bad regex or a
rule that would match everything is refused. `sentinel rules -dir rules/` lists them.

## Parsing

The server understands, with automatic detection:
- **Syslog:** RFC 5424, the BSD format and ISO timestamps (sshd, sudo, useradd and any daemon).
- **nginx and Apache:** combined access logs.
- **JSON application logs.**

Lines that match nothing are kept as plain messages, never dropped.

## Security

The tool that watches for attackers must not become a way in itself. See [SECURITY.md](SECURITY.md) and
the [threat model](docs/threat-model.md). Highlights:
- **Ingest:**
  - TLS 1.2+, with optional mutual TLS.
  - A token per source, stored only as a SHA-256 hash. The event's source is always the authenticated one, so a compromised web server cannot forge logs as the database server.
- **Secrets never reach storage.** Passwords, bearer tokens, API keys, JWTs, card numbers (Luhn-checked), Kenyan phone numbers and email addresses are masked before anything is stored.
- **Abuse-resistant.**
  - Gzip-bomb-proof size limits, line and batch caps, a rate limit per source, and backpressure (503) instead of unbounded memory.
  - Detection state is bounded, so rotating IP addresses cannot exhaust memory, and future-dated timestamps cannot hold windows open.
- **Least privilege everywhere:**
  - The ClickHouse server user can only create, insert and select in its own database; Grafana's user is read-only, with query limits.
  - systemd units drop every capability, use a syscall filter and a read-only file system, and give the agent read-only access to `/var/log` through the `adm` group.
- **Signed alerts.** Webhooks carry an HMAC signature with a timestamp, and plain-HTTP webhook targets are refused.

## Production install (systemd + Ansible)

```bash
GOOS=linux GOARCH=amd64 go build -trimpath -o dist/ ./cmd/sentinel ./cmd/sentinel-agent
sentinel token        # one token per source; the hash goes in the config
cp deploy/ansible/group_vars/all.example.yml deploy/ansible/group_vars/all.yml   # plus a vault.yml
ansible-playbook -i inventory.ini deploy/ansible/site.yml --ask-vault-pass
```

## Development

```bash
go test ./...                                     # unit and HTTP tests
SENTINEL_TEST_CLICKHOUSE_URL=http://localhost:8123 SENTINEL_TEST_CLICKHOUSE_USER=… go test ./internal/store
go run ./cmd/loggen -dir demo-logs                # demo logs with attacks
```
