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
  <img src="marketing/social.png" alt="watchd terminal card showing CO-RE eBPF execve and connect capture with HOST-12 and HOST-19 alerts" width="880">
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

`watchd` runs as a silent systemd daemon under `MemoryMax=128M` and `CPUQuota=15%`, combining L7 log sensors, file-integrity monitoring, MySQL spike detection, live threat-intelligence ingestion, and embedded CO-RE eBPF across `6` kernel tracepoints (`execve`, `connect`, `finit_module`, `bpf`, `ptrace`, and `socket` `AF_PACKET`). On macOS or Linux kernels below `5.8`, it falls back automatically to `/proc` polling. Every alert carries a verdict (`CONFIRMED_HOSTILE`, `SUSPICIOUS_VERIFY`, or `INFO`), a confidence score, and a one-line next step.

## Results

<p align="center">
  <img src="marketing/load-table.png" alt="watchd v1.3.0 measured CPU load by server tier from 10 to 1,000+ req/s" width="880">
</p>

<p align="center">
  <img src="marketing/results.svg" alt="watchd benchmark chart: 500-PID /proc sweep dropped from 47.12 ms to 15.20 ms (3.10x faster) and 100k Nginx lines dropped from 1.00 s to 0.65 s (1.54x faster)" width="880">
</p>

On `v1.3.0`, `100,000` combined Nginx access lines process in `0.68 s` user CPU (`~0.68%` of one core at `1,000` req/s, `18.39 MB` peak RSS), `500`-PID `/proc` sweeps complete in `15.20 ms` (`3.10x` faster, `1.73 MB/op`), and `120` imported Sigma rules evaluate `50,000` Nginx lines in `1.32 s` (`2.69x` faster via a single-pass combined RE2 pre-filter). Chaos and fuzz suites verified `300,000` hostile lines under `-race` and `1.24M` fuzz iterations with `0` races and `0` crashes; live eBPF capture verified on Linux `7.0.0-1028-nvidia` (`aarch64`).

## Continuous threat intelligence, decoys, and self-defense

Incorporate new threat intelligence into production fleets without rebuilding binaries or restarting daemons. Sync live IOC feeds (`watchd sync-feeds`) or convert SigmaHQ YAML detections into hot-reloadable JSON bundles (`watchd import-sigma`), validate them in CI with `watchd validate`, and distribute them over HTTPS (`bundle_url`, polling every `30–300 s`) or `/etc/watchd/rules.d/` (`5 s` atomic hot-reload, or instant on `SIGHUP`). A single-pass combined RE2 pre-filter keeps evaluation fast as your rule library grows. Generate per-install randomized honey `.env` credentials paired with `canary_keys` using `watchd gen-decoy`.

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
