<h1 align="center">watchd</h1>

<p align="center"><strong>watchd monitors Linux hosts, API logs, and MySQL databases for intrusion, persistence, and data exfiltration from a single static Go binary.</strong></p>

<p align="center">It compiles with zero external dependencies for Linux and macOS, stores state on local disk, and sends no telemetry.</p>

<p align="center">
  <img src="https://img.shields.io/badge/binary-static%20Go-222222?style=flat-square" alt="static Go binary">
  <img src="https://img.shields.io/badge/dependencies-stdlib%20only-222222?style=flat-square" alt="stdlib only">
  <img src="https://img.shields.io/badge/license-AGPL--3.0-222222?style=flat-square" alt="AGPL-3.0 license">
  <img src="https://img.shields.io/badge/account-none-222222?style=flat-square" alt="no account required">
</p>

## Install

| Platform | Command |
|---|---|
| Linux (amd64) | `make build-linux-amd64 && sudo cp dist/watchd-linux-amd64 /usr/local/bin/watchd` |
| Linux (arm64) | `make build-linux-arm64 && sudo cp dist/watchd-linux-arm64 /usr/local/bin/watchd` |
| macOS (local CLI scan) | `make build-darwin && cp dist/watchd-darwin /usr/local/bin/watchd` |

Copy the example configuration and systemd unit, then start the daemon or run an offline scan against any `.log`, `.log.gz`, or `.csv` file without installing the service.

```bash
sudo mkdir -p /etc/watchd/rules.d
sudo cp configs/config.example.json /etc/watchd/config.json
sudo cp configs/rules.d/example_custom.json /etc/watchd/rules.d/
sudo cp deploy/watchd.service /etc/systemd/system/
sudo cp deploy/logrotate.watchd /etc/logrotate.d/watchd
sudo systemctl daemon-reload && sudo systemctl enable --now watchd
```

Validate your configuration and rule bundles before deploying with `./dist/watchd-linux-amd64 validate -config configs/config.example.json -rules configs/rules.d`.

## Why

Your production Linux servers handle API traffic, SSH logins, cron jobs, and database queries, and a compromise often shows up in plain logs or `/proc` minutes before any external alert fires. Heavyweight EDR agents consume memory and require vendor accounts, while ad-hoc grep scripts miss multi-event sliding windows and host-level persistence.

`watchd` runs as a silent systemd daemon under `MemoryMax=128M` and `CPUQuota=15%`, tailing rotating logs and polling `/proc` and MySQL status without external packages. Every emitted alert carries a verdict (`CONFIRMED_HOSTILE`, `SUSPICIOUS_VERIFY`, or `INFO`), a confidence percentage, and a one-line next step.

Host-level `/proc` and file-integrity checks run on Linux; on macOS, the binary supports offline log scanning (`scan`), validation (`validate`), and sink testing (`test-alert`).

## Hot-reloadable rules and IOCs

Drop JSON rule files into `/etc/watchd/rules.d/` or point `bundle_url` at an HTTPS endpoint with an optional `bundle_sha256` digest. The watcher validates JSON and compiles all regular expressions before atomically swapping the active table; invalid updates are rejected with a `WATCHER-CONFIG-ERR` alert while the previous valid bundle stays active.

## Multi-channel alerting

Configure routing per severity (`P0`, `P1`, `P2`) across Slack webhooks, SMTP or HTTP email APIs, HTTP SMS webhooks, GCP Pub/Sub and Cloud Logging, AWS SNS (SigV4), and local JSONL. Alerts dispatch asynchronously through a bounded queue with exponential backoff so slow sinks never block log ingestion.

## Commands

```bash
watchd run        -config /etc/watchd/config.json -rules /etc/watchd/rules.d -silent  # 24x7 daemon
watchd scan       -file /path/to/app.log.gz -type http_json -config configs/config.example.json # offline file scan
cat audit.csv | watchd scan -stdin -type audit_csv                                              # stdin scan
watchd hunt       -indicators indicators.json /var/log/                                         # offline IOC hunt across files and archives
watchd validate   -config /etc/watchd/config.json -rules /etc/watchd/rules.d          # validate config and rules
watchd test-alert -config /etc/watchd/config.json -severity P1                             # send synthetic test alert
watchd reload     -config /etc/watchd/config.json                                          # send SIGHUP reload
watchd status     -config /etc/watchd/config.json                                          # read daemon status JSON
watchd version                                                                                  # print binary version
```

## Verify it yourself

```bash
go vet ./...
go test -v -race ./...
make build-linux-amd64 build-linux-arm64
```

The test suite verifies IP spoofing, SQL injection, paginated log scraping, canary keys, webhook redirects, SMTP and SSH brute-force, MySQL slow-log spikes, `/proc` memory-scraping and metadata checks, hot-reload rejection of invalid regexes, severity routing, and a 50,000-IP sliding-window stress test that enforces `< 50 MB` heap allocation.

## License

Licensed under the [GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0). Commercial licensing is available for closed-source or hosted deployments.

[Architecture](docs/ARCHITECTURE.md) · [Detection Patterns](docs/WATCHER_PATTERNS.md) · [Changelog](CHANGELOG.md)
