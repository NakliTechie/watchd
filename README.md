<h1 align="center">watchd</h1>

<p align="center"><strong>watchd monitors Linux hosts, API logs, cloud-storage transfers, and MySQL databases for intrusion, persistence, and data exfiltration from a single static Go binary with embedded CO-RE eBPF.</strong></p>

<p align="center">It compiles for Linux and macOS with zero runtime dependencies, stores all state on local disk, and sends no telemetry.</p>

<p align="center">
  <img src="https://img.shields.io/badge/release-v1.3.0-222222?style=flat-square" alt="v1.3.0 release">
  <img src="https://img.shields.io/badge/binary-7.9%20MB%20static-222222?style=flat-square" alt="7.9 MB static binary">
  <img src="https://img.shields.io/badge/license-AGPL--3.0-222222?style=flat-square" alt="AGPL-3.0 license">
  <img src="https://img.shields.io/badge/account-none-222222?style=flat-square" alt="no account required">
</p>

<p align="center">
  <img src="marketing/social.png" alt="watchd v1.1.0 terminal card showing CO-RE eBPF execve and connect capture with HOST-12 and HOST-19 alerts" width="880">
</p>

## Install

| Platform | Command |
|---|---|
| Linux (amd64) | `curl -fsSLO https://github.com/atrium-solutions/watchd/releases/latest/download/watchd-linux-amd64 && chmod +x watchd-linux-amd64 && sudo mv watchd-linux-amd64 /usr/local/bin/watchd` |
| Linux (arm64) | `curl -fsSLO https://github.com/atrium-solutions/watchd/releases/latest/download/watchd-linux-arm64 && chmod +x watchd-linux-arm64 && sudo mv watchd-linux-arm64 /usr/local/bin/watchd` |
| macOS (arm64 CLI) | `curl -fsSLO https://github.com/atrium-solutions/watchd/releases/latest/download/watchd-darwin-arm64 && chmod +x watchd-darwin-arm64 && mv watchd-darwin-arm64 /usr/local/bin/watchd` |
| From source | `CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o watchd ./cmd/watchd` |

Copy the example config and systemd unit, then start the daemon or scan any `.log`, `.log.gz`, `.zip`, or `.csv` file offline without installing a service.

```bash
sudo mkdir -p /etc/watchd/rules.d
sudo cp configs/config.example.json /etc/watchd/config.json
sudo cp deploy/watchd.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now watchd
```

Validate your config and rule bundles before deploying with `watchd validate -config configs/config.example.json -rules configs/rules.d`.

## Why

Your Linux servers handle web requests, SSH logins, cron jobs, cloud CLI transfers, and database queries, and automated intrusions often execute and exit in milliseconds before an external alert fires. Full SIEM and EDR stacks require multi-gigabyte managers and vendor accounts, while ad-hoc scripts miss sliding-window bursts, BYO-key cloud exfiltration, and kernel-level changes.

`watchd` runs as a silent systemd daemon under `MemoryMax=128M` and `CPUQuota=15%`, combining L7 log sensors, file-integrity monitoring, MySQL spike detection, and embedded CO-RE eBPF (`sys_enter_execve` and `sys_enter_connect`). On macOS or Linux kernels below `5.8`, it falls back automatically to `/proc` polling. Every alert carries a verdict (`CONFIRMED_HOSTILE`, `SUSPICIOUS_VERIFY`, or `INFO`), a confidence score, and a one-line next step.

## Results

<p align="center">
  <img src="marketing/results.svg" alt="watchd v1.1.0 benchmark chart: 500-PID /proc sweep dropped from 47.12 ms to 15.20 ms (3.10x faster) and 100k Nginx lines dropped from 1.00 s to 0.65 s (1.54x faster)" width="880">
</p>

500-PID `/proc` sweep latency dropped from `47.12 ms` (`4.93 MB/op`) to `15.20 ms` (`1.73 MB/op`, `3.10x` faster), and `100,000` combined Nginx access lines dropped from `1.00 s` to `0.65 s` (`~154k` lines/s, `17.75 MB` peak RSS, `~0.45%` of one core at `1,000` req/s). Reproduce with `go test -race -count=1 ./...` and `watchd scan -type nginx_access -file <access.log>`; live eBPF capture verified on Linux `7.0.0-1028-nvidia` (`aarch64`).

## Threat feeds, decoys, and self-defense

Sync MIT-licensed agentic-framework indicators from `ThreatDefence/agentic-attack-detections` with `watchd sync-feeds`, or convert SigmaHQ YAML rules into `rules.d/*.json` bundles with `watchd import-sigma`. Production fleets pull compiled bundles automatically over HTTPS (`bundle_url`, polling every `30–300 s`) or hot-reload `/etc/watchd/rules.d/` within `5 s` with zero restart. Generate per-install randomized honey `.env` credentials paired with `canary_keys` using `watchd gen-decoy`.

Point `self_defense.heartbeat_url` at a `POST` JSON webhook or `GET` ping monitor (Healthchecks.io, Uptime Kuma) so missing heartbeats alert if `root` stops the daemon or blocks egress; see [Architecture](docs/ARCHITECTURE.md#self-defense-heartbeat-and-anti-tamper-internalhostmonselfdefensego) for the JSON block and time-bounded `/run/watchd/maintenance` sentinel.

## Multi-channel alerting

Route alerts by severity (`P0`, `P1`, `P2`) across Slack webhooks, SMTP or HTTP email APIs, HTTP SMS webhooks, GCP Pub/Sub and Cloud Logging, AWS SNS (SigV4), local JSONL, and optional Ward signaling (`sinks.ward`). Alerts dispatch asynchronously through a bounded queue with exponential backoff so slow sinks never block ingestion.

## Commands

```bash
watchd run        -config /etc/watchd/config.json -rules /etc/watchd/rules.d -silent  # 24x7 daemon (eBPF + /proc + logs)
watchd scan       -file /path/to/access.log.gz -type nginx_access                     # offline log scan
watchd hunt       -indicators indicators.json /var/log/                               # offline IOC hunt across files and archives
watchd sync-feeds   -out /etc/watchd/rules.d/threatdefence.json                       # sync ThreatDefence MIT IOC feed bundle
watchd import-sigma -in ./sigma-rules/linux -out /etc/watchd/rules.d/sigma.json       # convert Sigma YAML rules to rules.d bundle
watchd gen-decoy    -out /var/www/app/.env.backup                                     # generate randomized honey .env and canary keys
watchd validate   -config /etc/watchd/config.json -rules /etc/watchd/rules.d          # validate config and rule bundles
watchd test-alert -config /etc/watchd/config.json -severity P1                        # send synthetic test alert
watchd reload     -config /etc/watchd/config.json                                     # send SIGHUP rule reload
watchd status     -config /etc/watchd/config.json                                     # read daemon status JSON
watchd version                                                                        # print binary version
```

## Verify it yourself

```bash
go vet ./...
go test -race -count=1 ./...
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/watchd-linux-arm64 ./cmd/watchd
```

The test suite verifies all `9` packages under `-race`: embedded CO-RE BPF ELF parsing (`6` tracepoints) and ring-buffer dispatch (`ebpfmon`), `HOST-01`..`HOST-33` host/eBPF/cloud-exfil/kernel-hardening sensors, self-defense heartbeat and tamper checks, Nginx/SQL/SMTP/SSH/syslog rules, Sigma YAML import, combined RE2 pre-filtering, decoy generation, and sliding-window memory bounds.

## License

Licensed under the [GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0). Commercial licensing is available for closed-source or hosted deployments.

[Architecture](docs/ARCHITECTURE.md) · [Detection Patterns](docs/WATCHER_PATTERNS.md) · [Changelog](CHANGELOG.md)
