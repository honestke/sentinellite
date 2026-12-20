# Threat model

**Assets:** the integrity and completeness of the log record (the evidence after an
incident); the secrets and personal data that appear in logs; the alerting channel;
and the availability of the collector during an attack, which is exactly when it matters.

**Actors:** an outside attacker on monitored hosts or the network; an attacker who has
compromised one monitored host (and its agent token); a malicious insider trying to
hide their actions; anyone who obtains a database backup.

| # | Threat | Mitigation | Test |
|---|---|---|---|
| T1 | Unauthenticated log injection | Token per source; 401 otherwise | `TestIngestRequiresAValidSourceToken` |
| T2 | Compromised web server forges logs as another source | Source assigned from the token, never the payload | `TestIngestEndToEndRaisesAlertsAndMasks` |
| T3 | Token theft from the server's config | Only SHA-256 hashes stored | `TestConfigValidation` |
| T4 | Logs and tokens sniffed in transit | TLS (optional mTLS); agent refuses plain HTTP | `TestRefusesUnsafeConfig` |
| T5 | Gzip bomb or huge lines exhaust memory | Decompressed-size limit, line and batch caps | `TestIngestLimits` |
| T6 | Flooding to hide an attack or crash the collector | Per-source rate limit; bounded queue with backpressure; detection runs before storage | `TestRateLimitPerSource`, `TestBackpressureWhenQueueIsFull` |
| T7 | IP rotation grows detection state without limit | Group cap with amortised eviction; sweeping | `TestStateIsBounded` |
| T8 | Future-dated lines keep windows open or evade them | Event time clamped to the server clock | `TestFutureTimestampsCannotHoldWindowsOpen` |
| T9 | Crafted log lines inject bad data into fields | IP fields validated; fields capped; JSON parsed defensively | `TestHostileInput` |
| T10 | SQL injection through log content | JSONEachRow inserts; no string-built SQL | `TestClickHouse` (hostile message round trip) |
| T11 | Passwords, tokens and phone numbers stored in a searchable database | Masking before storage | `mask` tests, `scripts/e2e.sh` |
| T12 | Rogue syslog sender | CIDR allow-list, connection cap, TLS option | `TestSyslogListenerOnlyAcceptsAllowedNetworks` |
| T13 | Forged or replayed alert webhooks | HMAC with timestamp and 5-minute tolerance | `TestSignedDelivery` |
| T14 | Dashboard user drops or edits data | Grafana's database user is read-only | `scripts/e2e.sh` |
| T15 | Malicious rule (ReDoS) or rule that matches everything | RE2 regex engine; length limit; validation | `TestCustomRulesOverrideAndValidate` |
| T16 | Lost logs during outages or restarts | Offsets saved only after the server accepts; atomic state file; retries | `TestShipsNewLinesAndResumesAfterRestart`, `TestRetriesUntilAcceptedWithoutLosingLines` |
| T17 | Missed lines when logs rotate | Old file drained before switching; truncation detected | `TestFollowsRotationAndTruncation` |
| T18 | Compromised collector used to pivot | Distroless non-root container; systemd sandbox with no capabilities | `systemd-analyze verify` in CI |

## Residual risks

- A root attacker on a monitored host can stop the agent or edit logs before they are read. The lines shipped up to that point are kept. An alert on agents going silent is planned.
- Detection is per server instance. Running several servers splits the counters, so use one server per site or a load balancer with source affinity.
- Masking uses patterns. Unusual secret formats can slip through, so add patterns for your own systems.
