# Changelog — `watchd`

All notable capabilities, detection rules, and engineering upgrades are logged here.
For the rule-by-rule specification, see [docs/WATCHER_PATTERNS.md](docs/WATCHER_PATTERNS.md).

## [1.1.0] — 2026-12-29
### Added
- **Embedded CO-RE eBPF sensors (`internal/ebpfmon`):** `13 KB` BPF ELF (`sys_enter_execve` + `sys_enter_connect`) embedded via `//go:embed` and loaded with pure-Go `cilium/ebpf` (`CGO_ENABLED=0`), capturing millisecond-lived commands and outbound connects in real time on Linux `>= 5.8` (verified live on Linux `7.0.0-1028-nvidia` `aarch64`), with automatic fallback to `/proc` polling.
- **Documentation & release assets:** Rebuilt `README.md` (`91` lines), added `marketing/social.png` (`1280×640`) and `marketing/results.svg`, and updated `docs/ARCHITECTURE.md`, `docs/WATCHER_PATTERNS.md`, and `configs/config.example.json`.

## [1.0.2] — 2026-12-29
### Performance
- **`O(1)` sliding-window expiry (`internal/rules/engine.go`, PR `#2`):** Doubly-linked list (`windowSet`) replacing `O(M)` map scans (`125.8x` faster hot key).
- **Zero-alloc `audit_delim` parser & lazy `MaskSecret` (PR `#3`):** `2.0x` faster with `0 allocs/op` on clean lines.

## [1.0.1] — 2026-12-29
### Performance
- **Single `/proc` snapshot across process sensors (`internal/hostmon`, PR `#5`):** `3.10x` faster (`47.12 ms` → `15.20 ms` on 500 PIDs) and `2.85x` less heap.
- **Zero-regex Nginx combined parser & query-scoped base64 SQLi fast path (`internal/rules/early_sensors.go`, PR `#6`):** `1.54x` faster (`1.00 s` → `0.65 s` on `100,000` lines).

## [1.0.0] — 2026-12-29
### Added
- **Static Go binary (`cmd/watchd`):** Supports `run`, `scan`, `hunt`, `sync-feeds`, `gen-decoy`, `validate`, `test-alert`, `reload`, `status`, and `version`.
- **Agentic-framework, cloud-exfil, and kernel sensors (`HOST-09`..`HOST-22`):** ShroudCloud empirical Linux EDR rules, unauthorized local LLM server check (`HOST-18`), cloud-agnostic BYO-key S3/GCS/Azure/R2/B2/Wasabi/MinIO exfil sensors (`HOST-19`..`HOST-21`), and runtime kernel IP forwarding/NAT spoofing (`HOST-22`).
- **Self-defense (`internal/hostmon/selfdefense.go`):** Configurable external dead-man's-switch heartbeat (`POST` JSON or `GET` ping), `WATCHD-TAMPER` alerts on unexpected shutdown or config/rules edits, and time-bounded `/run/watchd/maintenance` sentinel.
- **Web-tier & SQL early sensors (`internal/rules/early_sensors.go`):** `NGINX-IOC-IP`, `NGINX-SQLI-PROBE`, `NGINX-USER-BRUTEFORCE`, `NGINX-AI-CONFIG-PROBE`, `NGINX-SCANNER-UA`, `NGINX-ZOMBIE-PROBE`, and `SQL-DB-FOOTHOLD`.
- **Offline hunting, ThreatDefence feeds, decoys, and Ward signaling:** `watchd hunt` (`.log`/`.gz`/`.zip`, IP-rotation correlator, LLM-gateway key hunter, adversary scorecard), `watchd sync-feeds`, `watchd gen-decoy`, and optional `WardSink`.
- **Core API/log, MySQL, and host sensors:** `CANARY-01`, `IOC-01..03`, `SPOOF-01..04`, `SQLI-01..05`, `IPBIND-01..02`, `SPRAY-01`, `PANEL-01..02`, `PERSIST-01..07`, `WEBHOOK-01`, `EGRESS-02/07/08`, `SMTP-01..02`, `SSH-01..02`, `DB-01..03`, and `HOST-01..08`.
- **Cross-model review fixes (`b30868a`):** Resolved all Codex and Claude P0/P1 findings (defensive `Event.Meta` cloning, bundle-aware Nginx IOC/regex evaluation, PID-based self-exclusion, inbound SSH port-22 exclusion, upload-direction bucket matching, symlink alerts + `f.Stat()` TOCTOU fix, redacted heartbeat errors).
