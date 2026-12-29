# Architecture

`sec-watcher` is a single static Go binary built exclusively on the Go standard library. It combines compiled streaming sensors with hot-reloadable JSON rule and IOC bundles.

## Hybrid Detection Model

1. **Compiled in the Go binary (`internal/`):**
   - Rotating file tailer with inode and truncation tracking (`internal/tailer`).
   - Bounded sliding-window rule engine with periodic TTL eviction (`internal/rules`).
   - MySQL slow-log and `SHOW GLOBAL STATUS` spike monitor (`internal/dbmon`).
   - Linux `/proc/net/dev`, `/proc/net/tcp`, `/proc/<pid>`, and file-integrity monitors (`internal/hostmon`).
   - Asynchronous multi-channel alert dispatcher with severity routing and retries (`internal/alert`).
2. **Hot-reloaded at runtime (`rules.d/*.json` and optional `bundle_url`):**
   - Custom regex rules scoped by `log_type`.
   - IOC sets (`attacker_ips`, `planted_keys`, `leaked_internal_keys`, `canary_keys`, `tier0_accounts`, `sensitive_domains`, `campaign_patterns`, `rogue_users`).
   - Allowlists (`allowlist_ips`, `allowlist_cidrs`).

On reload (`mtime` poll, remote URL poll, or `SIGHUP`), `LoadAndCompileDir` validates all JSON and compiles every regex before atomically swapping the active `CompiledBundle` pointer. If validation fails, the previous valid bundle remains active and `WATCHER-CONFIG-ERR` is emitted.

## Alerting Architecture

`internal/alert` defines a `Sink` interface (`Name() string`, `Send(ctx, Event) error`) implemented using only Go stdlib HTTP/SMTP/crypto primitives:

- **Slack / Generic Webhook (`slack`)**
- **Email (`email`)** — direct SMTP (`net/smtp`) or generic JSON HTTP Email API
- **SMS (`sms`)** — generic HTTP POST webhook (defaults to `P0` only)
- **GCP (`gcp`)** — Pub/Sub REST API (with optional GCE metadata token) and Cloud Logging stdout JSON
- **AWS (`aws`)** — SNS `Publish` signed with pure-Go AWS SigV4
- **Local JSONL (`alert_log_file`)** — synchronous append-only audit trail

Remote sinks are fed from a bounded channel (`queue_size`, default `256`) with 3-attempt exponential backoff so unreachable endpoints never stall log ingestion.

## Resource Bounds

- **Memory:** All sliding-window maps enforce `max_window_map_entries` (default `10000`) plus a 60-second background TTL sweeper. The unit test suite includes a 50,000-IP stress test verifying `< 50 MB` heap allocation.
- **CPU & I/O:** Fast substring pre-filters run before JSON unmarshaling or regex evaluation. The shipped `deploy/sec-watcher.service` constrains the daemon to `MemoryMax=128M`, `CPUQuota=15%`, `Nice=15`, and `IOSchedulingClass=idle`.
