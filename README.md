<h1 align="center">sec-watcher</h1>

<p align="center"><strong>sec-watcher monitors Linux hosts, API logs, and MySQL databases for intrusion, persistence, and data exfiltration from a single static Go binary.</strong></p>

<p align="center">It compiles with zero external dependencies for Linux and macOS, stores state on local disk, and sends no telemetry.</p>

<p align="center">
  <img src="https://img.shields.io/badge/binary-static%20Go-222222?style=flat-square" alt="static Go binary">
  <img src="https://img.shields.io/badge/dependencies-stdlib%20only-222222?style=flat-square" alt="stdlib only">
  <img src="https://img.shields.io/badge/account-none-222222?style=flat-square" alt="no account required">
</p>

## Install

| Platform | Command |
|---|---|
| Linux (amd64) | `make build-linux-amd64 && sudo cp dist/sec-watcher-linux-amd64 /usr/local/bin/sec-watcher` |
| Linux (arm64) | `make build-linux-arm64 && sudo cp dist/sec-watcher-linux-arm64 /usr/local/bin/sec-watcher` |
| macOS (local CLI scan) | `make build-darwin && cp dist/sec-watcher-darwin /usr/local/bin/sec-watcher` |

Copy the example configuration and systemd unit, then start the daemon or run an offline scan against any `.log`, `.log.gz`, or `.csv` file without installing the service.

```bash
sudo mkdir -p /etc/sec-watcher/rules.d
sudo cp configs/config.example.json /etc/sec-watcher/config.json
sudo cp configs/rules.d/example_custom.json /etc/sec-watcher/rules.d/
sudo cp deploy/sec-watcher.service /etc/systemd/system/
sudo cp deploy/logrotate.sec-watcher /etc/logrotate.d/sec-watcher
sudo systemctl daemon-reload && sudo systemctl enable --now sec-watcher
```

Validate your configuration and rule bundles before deploying with `./dist/sec-watcher-linux-amd64 validate -config configs/config.example.json -rules configs/rules.d`.

## Why

Your production Linux servers handle API traffic, SSH logins, cron jobs, and database queries, and a compromise often shows up in plain logs or `/proc` minutes before any external alert fires. Heavyweight EDR agents consume memory and require vendor accounts, while ad-hoc grep scripts miss multi-event sliding windows and host-level persistence.

`sec-watcher` runs as a silent systemd daemon under `MemoryMax=128M` and `CPUQuota=15%`, tailing rotating logs and polling `/proc` and MySQL status without external packages. Every emitted alert carries a verdict (`CONFIRMED_HOSTILE`, `SUSPICIOUS_VERIFY`, or `INFO`), a confidence percentage, and a one-line next step.

Host-level `/proc` and file-integrity checks run on Linux; on macOS, the binary supports offline log scanning (`scan`), validation (`validate`), and sink testing (`test-alert`).

## Hot-reloadable rules and IOCs

Drop JSON rule files into `/etc/sec-watcher/rules.d/` or point `bundle_url` at an HTTPS endpoint with an optional `bundle_sha256` digest. The watcher validates JSON and compiles all regular expressions before atomically swapping the active table; invalid updates are rejected with a `WATCHER-CONFIG-ERR` alert while the previous valid bundle stays active.

## Multi-channel alerting

Configure routing per severity (`P0`, `P1`, `P2`) across Slack webhooks, SMTP or HTTP email APIs, HTTP SMS webhooks, GCP Pub/Sub and Cloud Logging, AWS SNS (SigV4), and local JSONL. Alerts dispatch asynchronously through a bounded queue with exponential backoff so slow sinks never block log ingestion.

## Commands

```bash
sec-watcher run        -config /etc/sec-watcher/config.json -rules /etc/sec-watcher/rules.d -silent  # 24x7 daemon
sec-watcher scan       -file /path/to/app.log.gz -type http_json -config configs/config.example.json # offline file scan
cat audit.csv | sec-watcher scan -stdin -type audit_csv                                              # stdin scan
sec-watcher validate   -config /etc/sec-watcher/config.json -rules /etc/sec-watcher/rules.d          # validate config and rules
sec-watcher test-alert -config /etc/sec-watcher/config.json -severity P1                             # send synthetic test alert
sec-watcher reload     -config /etc/sec-watcher/config.json                                          # send SIGHUP reload
sec-watcher status     -config /etc/sec-watcher/config.json                                          # read daemon status JSON
sec-watcher version                                                                                  # print binary version
```

## Verify it yourself

```bash
go vet ./...
go test -v -race ./...
make build-linux-amd64 build-linux-arm64
```

The test suite verifies IP spoofing, SQL injection, paginated log scraping, canary keys, webhook redirects, SMTP and SSH brute-force, MySQL slow-log spikes, `/proc` memory-scraping and metadata checks, hot-reload rejection of invalid regexes, severity routing, and a 50,000-IP sliding-window stress test that enforces `< 50 MB` heap allocation.

---

[Architecture](docs/ARCHITECTURE.md) · [Detection Patterns](docs/WATCHER_PATTERNS.md) · [Changelog](CHANGELOG.md)
