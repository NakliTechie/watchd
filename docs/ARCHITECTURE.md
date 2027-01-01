# Architecture

`watchd` is a single static Go binary (`CGO_ENABLED=0`) that embeds a `21 KB` CO-RE eBPF ELF object (`internal/ebpfmon/watchd_sensors_bpfel.o`) loaded via pure-Go `cilium/ebpf`. It combines real-time kernel tracepoints, `/proc` host-integrity snapshots, streaming L7 log sensors, continuous threat-intelligence ingestion, offline forensic hunting, and hot-reloadable JSON rule bundles.

## Binary vs. External Rules Boundary

- **Inside the binary (changes only for kernel or engine updates):** CO-RE eBPF sensors, stateful behavioral detectors (sliding-window rate/spray/rhythm/correlation, DB spike monitors, FIM/egress/proc monitors, self-defense), and the `rules.d` / Sigma loader.
- **Outside the binary in `rules.d/*.json` (updates daily with zero binary rebuilds):** All stateless L7 web signature rules (`configs/rules.d/default-web.json`), IOC bundles (`configs/rules.d/aof-iocs.json`), compiled Sigma packs, and `ward`-generated rules. Every matched `rules.d` rule automatically feeds into `CORR-MULTI-TACTIC` correlation. If `rules_dir` is empty on startup, `watchd` logs a warning and runs eBPF and stateful detectors only.

## Detection Layers

1. **Kernel eBPF sensors (`internal/ebpfmon`, Linux `>= 5.8` with BTF):**
   - `tracepoint/syscalls/sys_enter_execve`: captures `pid`, `uid`, `comm`, `filename`, and `argv[0..4]` synchronously on every `execve()` before short-lived commands (`setsid`, `crontab`, `sysctl`, `iptables`, `nft`, `aws s3 cp`, `setcap`, dot-hidden binaries, `memfd:`) exit.
   - `tracepoint/syscalls/sys_enter_connect`: captures outbound IPv4 `connect()` calls (`pid`, `uid`, `comm`, `dst_ip`, `dst_port`) for exact connection direction, IMDS `169.254.169.254` theft (`HOST-30`), and `SYN_SENT` scan detection.
   - `tracepoint/syscalls/sys_enter_finit_module`, `sys_enter_bpf` (`BPF_PROG_LOAD`), `sys_enter_ptrace` (`ATTACH`/`SEIZE`/`POKETEXT`/`POKEDATA`), and `sys_enter_socket` (`AF_PACKET`): filtered in-kernel so normal workloads pay near-zero ring-buffer traffic while post-boot LKM loads (`HOST-25`), eBPF/BPFDoor rootkits (`HOST-26`), and `ptrace` injection (`HOST-27`) fire in milliseconds.
   - Streams fixed-size records over a `1 MiB` BPF ring buffer directly into `hostmon` evaluators (`HOST-09`..`HOST-33`). On macOS, older kernels, or non-root runs, `watchd` logs a notice and continues with `/proc` polling.
2. **Host egress, process, and file-integrity monitors (`internal/hostmon`):**
   - Single-pass `/proc` snapshot shared across `HOST-08`, `HOST-09..15`, `HOST-18..24`, `HOST-29`, and `HOST-32..33` (`3.10x` faster and `2.85x` less heap than separate walks).
   - Descriptor-based `f.Stat()` file hashing and symlink alerts for MySQL plugins (`HOST-04`), web roots and cron (`HOST-05`), SSH `authorized_keys` and `/etc/passwd` (`HOST-06`), multi-cloud credential files (`HOST-21`), and privilege/persistence files (`/etc/ld.so.preload`, `sudoers`, `pam.d`, `systemd`, `shadow`, shell startup scripts, and apt/yum repo configs, `HOST-28`).
   - `/proc/net/dev` egress spikes (`HOST-01`), `/proc/net/tcp` external connections and socket-to-PID correlation (`HOST-02..03`, `HOST-16..17`), and `/proc/sys` kernel-hardening diffs (`ip_forward`, `rp_filter`, `core_pattern`, `unprivileged_bpf_disabled`, `HOST-22` & `HOST-31`).
3. **Streaming log engine and database monitor (`internal/tailer`, `internal/rules`, `internal/dbmon`):**
   - Rotating file tailer with inode and truncation tracking.
   - Zero-regex `nginx_access` combined parser (`parseNginxCombined`), zero-alloc `audit_delim` parser (`parseAuditDelim`), lazy `MaskSecret`, `O(1)` doubly-linked list sliding-window expiry (`windowSet`), and a single-pass combined RE2 pre-filter per `log_type` (`2.69x` faster on `120` imported Sigma rules).
   - `syslog`/`kern.log` rootkit sensor (`KERN-BPF-ROOTKIT`) and MySQL slow-log + `SHOW GLOBAL STATUS` spike monitor (`DB-01..03`).
4. **Offline hunting, IOC feed sync, and decoys (`internal/hunt`, `internal/feeds`):**
   - `watchd hunt`: scans files, `.gz`, and `.zip` archives for primary/context IOCs, correlates IP rotations via Union-Find, detects stolen LLM-gateway keys, and runs adversary-emulation scorecards.
   - `watchd sync-feeds`: fetches external HTTPS threat-intelligence IOC feeds (IPv4 indicators, offensive User-Agents, proxy pools), validates non-empty responses, filters private/loopback IPs, and writes a SHA-256-hashed `rules.d/*.json` bundle.
   - `watchd import-sigma`: pure-Go converter that walks a Sigma `.yml`/`.yaml` file or directory, compiles supported Linux/webserver/SSH/syslog rules (skipping Windows/cloud-only or `< 6`-char noisy patterns), and writes a SHA-256-hashed `rules.d/*.json` bundle.
   - `watchd gen-decoy`: creates a per-install randomized honey `.env` (`O_EXCL`, never overwrites) and prints matching `canary_keys` to stderr.
5. **Production rule delivery and hot reload (`internal/rules/loader.go`):**
   - **HTTPS pull (`bundle_url`):** CI runs `watchd import-sigma` / `watchd sync-feeds`, validates with `watchd validate`, and uploads `bundle.json` to an HTTPS bucket (S3, R2, GCS). Production hosts poll every `bundle_poll_seconds` (default `300 s`, minimum `30 s`). Leave `bundle_sha256` empty for auto-updating HTTPS feeds, or pin `bundle_sha256` for immutable releases.
   - **Push to `rules.d/`:** Ansible/GitOps writes `*.json` into `/etc/watchd/rules.d/` (touch `/run/watchd/maintenance` first when `watch_config_integrity` is enabled). `watchd` detects `mtime` changes within `5 s` (or immediately on `SIGHUP`), compiles every regex, and swaps `CompiledBundle` atomically under `bundleMu`; invalid updates emit `WATCHER-CONFIG-ERR` and keep the last valid bundle active.

## Self-Defense Heartbeat and Anti-Tamper (`internal/hostmon/selfdefense.go`)

`self_defense` detects root-level attempts to silence `watchd`:

- **Dead-man's-switch heartbeat:** When `self_defense.heartbeat_url` (or `-heartbeat-url`) is set, `watchd` sends an immediate startup ping and then ticks every `heartbeat_interval_seconds` (default `60` s, minimum `5` s) with redirects disabled and a `5` s timeout.
  - `heartbeat_method: "POST"` (default) posts JSON: `{"host","pid","version","ts","uptime_s","alerts_emitted"}`.
  - `heartbeat_method: "GET"` sends an empty ping for external dead-man's-switch push monitors.
  - Setting `heartbeat_bearer_env` attaches `Authorization: Bearer <token>`, requires `https://` (except `localhost`/`127.0.0.1`), and fails loudly if the env var is unset. Error logs redact the endpoint to `scheme://host`.
- **Shutdown and config tamper alerts (`WATCHD-TAMPER`):** Unexpected `SIGTERM` shutdowns (`alert_on_shutdown: true`) and runtime edits or deletions of `config.json` or `rules.d/*.json` (`watch_config_integrity: true`) emit `P0` `WATCHD-TAMPER`.
- **Time-bounded maintenance mode:** Run `sudo touch /run/watchd/maintenance` before planned restarts or rule upgrades. The sentinel auto-expires after `maintenance_max_minutes` (default `60`).

## Alerting Architecture (`internal/alert`)

`Dispatcher.Emit` defensively clones `Event.Meta` at entry and routes alerts asynchronously across a bounded queue (`queue_size`, default `256`) with 3-attempt exponential backoff and a `3 s` bounded shutdown drain on `SIGTERM` so unreachable sinks never hang exit:

- **Slack / generic webhook (`slack`)**
- **Email (`email`)** — direct SMTP or JSON HTTP API
- **SMS (`sms`)** — HTTP POST webhook
- **GCP (`gcp`)** — Pub/Sub REST API and Cloud Logging stdout JSON
- **AWS (`aws`)** — SNS `Publish` with pure-Go SigV4
- **Ward (`ward`)** — optional JSONL drop-file and/or localhost Bearer webhook
- **Local JSONL (`alert_log_file`)** — synchronous append-only audit trail

## Resource Bounds

- **Memory:** Sliding-window maps enforce `max_window_map_entries` (default `10000`) plus a 60-second TTL sweeper; measured peak RSS on `v1.3.0` is `18.39 MB` (`deploy/watchd.service` caps at `MemoryMax=128M`).
- **CPU:** Measured `~0.68%` of one core at `1,000` Nginx req/s (`0.68 s` per `100,000` lines), `15.20 ms` per `500`-PID `/proc` sweep, and `1.32 s` per `50,000` Nginx lines with `120` imported Sigma rules (`CPUQuota=15%`, `Nice=15`, `IOSchedulingClass=idle`).
