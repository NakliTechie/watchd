# Changelog — `watchd`

All notable capabilities, detection rules, and engineering upgrades are logged here.
For the rule-by-rule specification, see [docs/WATCHER_PATTERNS.md](docs/WATCHER_PATTERNS.md).

## [1.4.1] — 2026-12-31
### Fixed
- **Linux `6.8` `cgroup_skb/egress` verifier compatibility (`internal/ebpfmon`):** Removed disallowed `bpf_get_current_pid_tgid` helper calls from softirq `cgroup_skb/egress` context so the full CO-RE eBPF object passes verification cleanly on stock Ubuntu `24.04` kernels.
- **Graceful BPF LSM detection (`internal/ebpfmon/loader_linux.go`):** Check `/sys/kernel/security/lsm` for `bpf` before loading the collection so default Linux kernels without `lsm=...,bpf` still load all `6` syscall tracepoints and `cgroup_skb/egress`.
- **Standard systemd symlink filtering (`HOST-28`):** Ignore standard `/etc/systemd/system/*.service` symlinks pointing to `/usr/lib/systemd/system/`, `/lib/systemd/system/`, or `/dev/null` to eliminate false positives on stock Ubuntu/Debian hosts.

## [1.4.0] — 2026-12-31
### Added
- **BPF LSM & `cgroup_skb/egress` indicator-map matching (`internal/ebpfmon`):** Expanded embedded CO-RE eBPF ELF (`31 KB`) with `cgroup_skb/egress` in-kernel `ioc_ipv4` hash-map lookup (`HOST-36`), `BPF LSM` hooks (`lsm/ptrace_access_check`, `lsm/file_open`, `lsm/socket_connect`) for `io_uring`/TOCTOU-resistant observation, and a `ringbuf_drops` counter map.
- **PostgreSQL monitoring (`internal/dbmon`):** Added `DB-04` (PostgreSQL slow-query `duration:` ms spikes, rate bursts, and `COPY ... TO PROGRAM` / `pg_read_file` / `pg_sleep` detection) and `DB-05` (`pg_stat_activity` active-query spikes, lock storms, and connection spikes).
- **Host, web, and correlation rules (`HOST-34..36`, `NGINX-AI-READER-PROBE`, `NGINX-REGISTRY-WRITE`, `NGINX-AOF-PROBE`, `CORR-MULTI-TACTIC`, `SPRAY-RHYTHM-01`):** Coding-agent bypass/offensive spawn detection (`HOST-34`), shadow LLM model-weight staging (`HOST-35`), AI-assistant config FIM (`HOST-28`), offensive-framework isolation probe and web URI checks, cross-rule multi-tactic escalation (`>= 3` tactics in 15m), and low-jitter fixed-rhythm spray detection.
- **Agent contract & tool manifest (`DRIVER.md`, `watchd manifest`):** Added `DRIVER.md` (§0) and machine-readable `watchd manifest` JSON declaring every CLI command and marking privileged/external-alerting commands explicitly person-only.
- **Mandatory 4-tier release stress gate (`scripts/release_stress.sh`, `make release-stress`):** Gates every `v*` release on a `10,000` lines/s live daemon soak (`120` Sigma rules, log rotations, `SIGHUP`, bounded `SIGTERM`), a `500,000`-line burst (`50,000` IPs), full `-race` chaos tests, and native Go fuzzing.

### Fixed
- **Bounded live line memory (`internal/tailer/tailer.go`):** Replaced `ReadString('\n')` with bounded `ReadSlice('\n')` so multi-megabyte newline-free log lines never allocate beyond the `1 MiB` line cap.

## [1.3.0] — 2026-12-30
### Added
- **Kernel and persistence sensors (`HOST-31`..`HOST-33`, expanded `HOST-28`):** Runtime `/proc/sys/kernel/core_pattern` and `unprivileged_bpf_disabled` tampering (`HOST-31`), dot-hidden binary execution under `/tmp`/`/var/tmp`/`/dev/shm`/`/home`/`/root` (`HOST-32`), privileged Linux capability assignment via `setcap` (`HOST-33`), and expanded FIM for shell startup scripts (`/etc/profile`, `/etc/bash.bashrc`, `~/.bashrc`, `~/.profile`) and package repository configs (`/etc/apt/sources.list*`, `/etc/yum.repos.d/*`).
- **Sigma YAML importer (`watchd import-sigma`):** Pure-Go converter turning Linux/webserver/SSH/syslog Sigma YAML files or directories into hot-reloadable `rules.d/*.json` bundles.
- **Single-pass combined RE2 pre-filter (`internal/rules`):** Compiles one combined pre-filter per `log_type`, speeding up `120`-rule Sigma evaluation by `2.69x` (`3.55 s` → `1.32 s` on `50,000` Nginx lines).
- **Bounded shutdown drain (`internal/alert`):** Caps `SIGTERM` alert-sink drain at `3 s` so unreachable webhooks never stall daemon exit.

## [1.2.0] — 2026-12-30
### Added
- **Expanded CO-RE eBPF (`21 KB` ELF, 6 tracepoints):** Added in-kernel-filtered `sys_enter_finit_module`, `sys_enter_bpf` (`BPF_PROG_LOAD`), `sys_enter_ptrace` (`ATTACH`/`SEIZE`/`POKETEXT`/`POKEDATA`), and `sys_enter_socket` (`AF_PACKET`) alongside `sys_enter_execve` and `sys_enter_connect`.
- **Eight new host/kernel rules (`HOST-23`..`HOST-30`):** Fileless `memfd` exec (`HOST-23`), web/DB worker spawning shells (`HOST-24`), post-boot kernel module loads (`HOST-25`), unauthorized `BPF_PROG_LOAD` / `AF_PACKET` raw sockets (`HOST-26`), `ptrace` code injection (`HOST-27`), `/etc/ld.so.preload` + `sudoers` + `pam.d` + `systemd` + `shadow` FIM (`HOST-28`), container escapes + deleted-binary exec + log-clearing (`HOST-29`), and kernel-level `169.254.169.254` IMDS `connect()` (`HOST-30`).
- **Web and syslog rules:** `NGINX-WEB-EXPLOIT` (`/.env`, `/.git`, `../`, `${jndi:`, `{{...}}` SSTI), `NGINX-4XX-BURST` per-IP 4xx/5xx burst detector, and `KERN-BPF-ROOTKIT` (`syslog` `bpf_probe_write_user` warning).
- **Zero-regression benchmark verified:** `100,000` Nginx lines `0.67 s` → `0.68 s` user CPU (`18.39 MB` peak RSS); static binaries `7.9–8.6 MB`.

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
- **Agentic-framework, cloud-exfil, and kernel sensors (`HOST-09`..`HOST-22`):** Agentic-framework Linux EDR rules, unauthorized local LLM server check (`HOST-18`), cloud-agnostic BYO-key S3/GCS/Azure/R2/B2/Wasabi/MinIO exfil sensors (`HOST-19`..`HOST-21`), and runtime kernel IP forwarding/NAT spoofing (`HOST-22`).
- **Self-defense (`internal/hostmon/selfdefense.go`):** Configurable external dead-man's-switch heartbeat (`POST` JSON or `GET` ping), `WATCHD-TAMPER` alerts on unexpected shutdown or config/rules edits, and time-bounded `/run/watchd/maintenance` sentinel.
- **Web-tier & SQL early sensors (`internal/rules/early_sensors.go`):** `NGINX-IOC-IP`, `NGINX-SQLI-PROBE`, `NGINX-USER-BRUTEFORCE`, `NGINX-AI-CONFIG-PROBE`, `NGINX-SCANNER-UA`, `NGINX-ZOMBIE-PROBE`, and `SQL-DB-FOOTHOLD`.
- **Offline hunting, IOC feeds, decoys, and Ward signaling:** `watchd hunt` (`.log`/`.gz`/`.zip`, IP-rotation correlator, LLM-gateway key hunter, adversary scorecard), `watchd sync-feeds`, `watchd gen-decoy`, and optional `WardSink`.
- **Core API/log, MySQL, and host sensors:** `CANARY-01`, `IOC-01..03`, `SPOOF-01..04`, `SQLI-01..05`, `IPBIND-01..02`, `SPRAY-01`, `PANEL-01..02`, `PERSIST-01..07`, `WEBHOOK-01`, `EGRESS-02/07/08`, `SMTP-01..02`, `SSH-01..02`, `DB-01..03`, and `HOST-01..08`.
- **Cross-model review fixes (`b30868a`):** Resolved all Codex and Claude P0/P1 findings (defensive `Event.Meta` cloning, bundle-aware Nginx IOC/regex evaluation, PID-based self-exclusion, inbound SSH port-22 exclusion, upload-direction bucket matching, symlink alerts + `f.Stat()` TOCTOU fix, redacted heartbeat errors).
