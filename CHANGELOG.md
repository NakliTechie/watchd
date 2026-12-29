# Changelog — `sec-watcher`

All notable capabilities, detection rules, and engineering upgrades are logged here.
For the rule-by-rule specification, see [docs/WATCHER_PATTERNS.md](docs/WATCHER_PATTERNS.md).

## [1.0.0] — 2026-12-29
### Added
- **Zero-dependency static Go binary (`cmd/sec-watcher`):** Supports `run`, `scan` (`.log`/`.log.gz`/`.csv`/stdin), `validate`, `test-alert`, `reload`, `status`, and `version`.
- **Structured alert verdicts (`internal/alert`):** Every alert across Slack, Email (SMTP or HTTP API), SMS, GCP (Pub/Sub + Cloud Logging), AWS (SNS SigV4), and JSONL includes `Verdict` (`CONFIRMED_HOSTILE` / `SUSPICIOUS_VERIFY` / `INFO`), `Confidence` (`0–100%`), and a 1-line `ActionHint`.
- **API & Log Detection Engine (`internal/rules`):**
  - Honeypot canary key trap (`CANARY-01`).
  - IP spoofing & load-balancer bypass (`SPOOF-01..04`).
  - IP-binding tripwires (`IPBIND-01..02`) and cross-account spraying (`SPRAY-01`).
  - SQL injection & time-based probes (`SQLI-01..05`).
  - Webhook redirect watch (`WEBHOOK-01`), mass log scraping (`EGRESS-08`), multi-account mail spraying (`EGRESS-02`), and spoofed protected sender domains (`EGRESS-07`).
  - Account takeover & persistence (`PANEL-01..02`, `PERSIST-01..07`) with configurable sensitive domains, campaign patterns, and rogue users.
  - SMTP relay (`SMTP-01..02`) and Linux SSH auth (`SSH-01..02`) monitoring.
- **Hot-Reloadable Rule & IOC Bundles (`internal/rules/loader.go`):** Atomic `rules.d/*.json` and optional SHA-256-verified HTTPS bundle poller with `SIGHUP` and `mtime` reload plus pre-swap regex validation.
- **Database Monitor (`internal/dbmon`):** MySQL slow-log `Rows_examined` and dangerous SQL detection (`DB-01`), plus `SHOW GLOBAL STATUS` QPS, `Bytes_sent`, and `Threads_connected` spike detection (`DB-02..03`).
- **Linux Host Egress & Integrity Monitor (`internal/hostmon`):** `/proc/net/dev` outbound TX spikes (`HOST-01`), `/proc/net/tcp` external connections (`HOST-02..03`), MySQL plugin `.so` SHA-256 watch (`HOST-04`), web root & cron persistence watch (`HOST-05`), `authorized_keys` & `/etc/passwd` watch (`HOST-06`), `/proc/<pid>/mem` scraping & `/tmp` execution watch (`HOST-07`), and cloud metadata token theft watch (`HOST-08`).
- **24x7 Low-Resource Hardening:** Hard max-entry caps + background TTL sweeper (`< 50 MB` heap under 50,000-IP stress test), hardened `deploy/sec-watcher.service` (`MemoryMax=128M`, `CPUQuota=15%`, `Nice=15`, `IOSchedulingClass=idle`), and `deploy/logrotate.sec-watcher`.
