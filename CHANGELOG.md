# Changelog

## 0.1.0 – 2026-12-21

First release.

- Agent that follows files through rotation and truncation, with at-least-once gzip delivery over TLS.
- HTTPS ingest with per-source tokens, rate limits and backpressure; syslog over TCP/TLS for network devices.
- Parsers for syslog (RFC 5424, BSD, ISO), nginx/Apache access logs and JSON logs; classification of sshd, sudo and useradd events.
- Masking of secrets and personal data before storage.
- Streaming detection engine with 12 built-in rules mapped to MITRE ATT&CK, plus custom YAML rules.
- ClickHouse storage with retention TTL; Grafana dashboard; signed webhook alerts.
- Docker Compose demo, hardened systemd units and an Ansible playbook.
