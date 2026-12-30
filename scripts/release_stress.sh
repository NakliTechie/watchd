#!/usr/bin/env bash
set -euo pipefail

# Mandatory pre-release stress gate for watchd.
# Runs across both Linux (CI / production hosts) and macOS (developer laptops):
#   Tier 1: Sustained 10,000 lines/s live daemon soak (10s = 100k lines, 120 Sigma rules,
#           2 log rotations, 3 SIGHUP reloads, unreachable HTTPS sink, bounded SIGTERM exit)
#   Tier 2: 500,000-line high-cardinality burst (50,000 distinct IPs + 120 Sigma rules)
#   Tier 3: Full -race test & chaos suite (32 MiB line, slowloris webhook, eviction storms)
#   Tier 4: Native Go fuzz smoke (3s)

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [ -n "${CI:-}" ]; then
  MIN_BURST_LPS="${MIN_BURST_LPS:-50000}"
else
  MIN_BURST_LPS="${MIN_BURST_LPS:-120000}"
fi
MAX_RSS_MB="${MAX_RSS_MB:-64}"
MAX_SHUTDOWN_S="${MAX_SHUTDOWN_S:-4.5}"

TMPD="$(mktemp -d /tmp/watchd-release-stress.XXXXXX)"
trap 'rm -rf "$TMPD"' EXIT

echo "[release-stress] Building static watchd binary..."
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$TMPD/watchd" ./cmd/watchd

echo "[release-stress] Validating example config and rules.d..."
"$TMPD/watchd" validate -config configs/config.example.json -rules configs/rules.d

echo "[release-stress] Running Tier 1 (10k/s live soak) & Tier 2 (500k burst)..."
python3 - "$TMPD" "$MIN_BURST_LPS" "$MAX_RSS_MB" "$MAX_SHUTDOWN_S" <<'PY'
import json
import os
import resource
import signal
import subprocess
import sys
import time

tmpd = sys.argv[1]
min_burst_lps = float(sys.argv[2])
max_rss_mb = float(sys.argv[3])
max_shutdown_s = float(sys.argv[4])
watchd_bin = os.path.join(tmpd, "watchd")

# Build 120-rule Sigma-style rules.d bundle
rdir = os.path.join(tmpd, "rules120")
os.makedirs(rdir, exist_ok=True)
rules = [
    {
        "id": f"SIGMA-REL-{k:03d}",
        "log_type": "nginx_access",
        "severity": "P1",
        "title": f"Release Stress Rule {k}",
        "pattern": f"/rare-release-signature-{k:03d}-[a-z0-9]+",
    }
    for k in range(120)
]
with open(os.path.join(rdir, "sigma120.json"), "w", encoding="utf-8") as f:
    json.dump({"version": "release-stress", "regex_rules": rules}, f)

def make_batch(start_idx: int, count: int) -> str:
    lines = []
    for i in range(start_idx, start_idx + count):
        ip = f"198.51.{(i // 250) % 200}.{(i % 250) + 1}"  # up to 50,000 distinct IPs
        mod = i % 10000
        if mod == 100:
            lines.append(f'203.0.113.{(i // 10000) % 50 + 1} - - [30/Dec/2026:10:00:01 +0000] "GET /.env HTTP/1.1" 404 12 "-" "Mozilla/5.0"\n')
        elif mod == 200:
            lines.append(f'203.0.113.{(i // 10000) % 50 + 1} - - [30/Dec/2026:10:00:02 +0000] "POST /v2/app/blobs/uploads/ HTTP/1.1" 401 12 "-" "curl/8.4"\n')
        elif mod == 300:
            lines.append(f'203.0.113.{(i // 10000) % 50 + 1} - - [30/Dec/2026:10:00:03 +0000] "GET /api/v1/users HTTP/1.1" 200 12 "-" "Claude-User/1.0"\n')
        else:
            lines.append(f'{ip} - - [30/Dec/2026:10:00:05 +0000] "GET /api/v1/items/{i % 1000} HTTP/1.1" 200 42 "-" "Mozilla/5.0"\n')
    return "".join(lines)

def pid_rss_mb(pid: int) -> float:
    out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip()
    return int(out) / 1024.0 if out else 0.0

# --- TIER 1: Sustained 10,000 lines/s live daemon soak (10s = 100,000 lines) ---
live_log = os.path.join(tmpd, "live.log")
alerts_log = os.path.join(tmpd, "alerts.jsonl")
open(live_log, "w", encoding="utf-8").close()

with open("configs/config.example.json", encoding="utf-8") as f:
    cfg = json.load(f)
cfg["pid_file"] = os.path.join(tmpd, "watchd.pid")
cfg["status_file"] = os.path.join(tmpd, "status.json")
cfg["rules_dir"] = rdir
cfg["log_inputs"] = [{"path": live_log, "type": "nginx_access"}]
cfg["alert"]["silent"] = True
cfg["alert"]["cooldown_seconds"] = 300
cfg["alert"]["alert_log_file"] = alerts_log
cfg["alert"]["sinks"] = {"slack": {"webhook_url": "https://127.0.0.1:1/unreachable"}}
cfg["host_monitor"]["enabled"] = False
cfg["db_monitor"]["enabled"] = False
cfg["self_defense"]["watch_config_integrity"] = False
cfg["self_defense"]["alert_on_shutdown"] = False
cfg["self_defense"]["heartbeat_url"] = ""

live_cfg = os.path.join(tmpd, "live.json")
with open(live_cfg, "w", encoding="utf-8") as f:
    json.dump(cfg, f)

# Pre-generate 10x 10,000-line batches so generation time doesn't skew 10k/s pacing
batches = [make_batch(sec * 10000, 10000) for sec in range(10)]

proc = subprocess.Popen(
    [watchd_bin, "run", "-config", live_cfg, "-rules", rdir, "-silent"],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.PIPE,
    text=True,
)
time.sleep(0.5)
peak_live_rss = 0.0
for sec, payload in enumerate(batches):
    t_start = time.monotonic()
    if sec in (3, 7):
        os.rename(live_log, f"{live_log}.{sec}")
        open(live_log, "w", encoding="utf-8").close()
    with open(live_log, "a", encoding="utf-8") as lf:
        lf.write(payload)
    if sec in (2, 5, 8):
        proc.send_signal(signal.SIGHUP)
    peak_live_rss = max(peak_live_rss, pid_rss_mb(proc.pid))
    rem = 1.0 - (time.monotonic() - t_start)
    if rem > 0:
        time.sleep(rem)

time.sleep(0.6)
peak_live_rss = max(peak_live_rss, pid_rss_mb(proc.pid))
t_sig = time.monotonic()
proc.send_signal(signal.SIGTERM)
rc = proc.wait(timeout=15)
shutdown_s = time.monotonic() - t_sig
stderr_out = proc.stderr.read() if proc.stderr else ""

live_alerts = 0
if os.path.isfile(alerts_log):
    with open(alerts_log, encoding="utf-8") as af:
        live_alerts = sum(1 for ln in af if ln.strip())

print(
    f"[Tier 1 PASS check] 10k/s live soak (100k lines, 120 Sigma rules, 2 rotations, 3 SIGHUP): "
    f"exit={rc} shutdown={shutdown_s:.2f}s peak_rss={peak_live_rss:.2f}MB alerts={live_alerts}"
)
if rc != 0:
    raise SystemExit(f"Tier 1 FAILED: daemon exited {rc}: {stderr_out}")
if shutdown_s > max_shutdown_s:
    raise SystemExit(f"Tier 1 FAILED: SIGTERM shutdown {shutdown_s:.2f}s > {max_shutdown_s}s")
if peak_live_rss > max_rss_mb:
    raise SystemExit(f"Tier 1 FAILED: live peak RSS {peak_live_rss:.2f}MB > {max_rss_mb}MB")
if live_alerts < 10:
    raise SystemExit(f"Tier 1 FAILED: expected >= 10 live alerts, got {live_alerts}")

# --- TIER 2: 500,000-line high-cardinality burst (50,000 distinct IPs + 120 Sigma rules) ---
burst_log = os.path.join(tmpd, "burst_500k.log")
with open(burst_log, "w", encoding="utf-8") as bf:
    for chunk in range(5):
        bf.write(make_batch(chunk * 100000, 100000))

t0 = time.monotonic()
res = subprocess.run(
    [watchd_bin, "scan", "-type", "nginx_access", "-rules", rdir, "-file", burst_log],
    capture_output=True,
    text=True,
    check=True,
)
wall_s = time.monotonic() - t0
lps = 500000.0 / max(wall_s, 0.001)
ru = resource.getrusage(resource.RUSAGE_CHILDREN)
# macOS reports ru_maxrss in bytes; Linux reports kilobytes
rss_mb = (ru.ru_maxrss / (1024.0 * 1024.0)) if sys.platform == "darwin" else (ru.ru_maxrss / 1024.0)
burst_alerts = sum(1 for ln in res.stdout.splitlines() if '"rule_id"' in ln)

print(
    f"[Tier 2 PASS check] 500k burst (50k IPs, 120 Sigma rules): "
    f"wall={wall_s:.2f}s throughput={lps:,.0f} lines/s peak_rss={rss_mb:.2f}MB alerts={burst_alerts}"
)
if lps < min_burst_lps:
    raise SystemExit(f"Tier 2 FAILED: throughput {lps:,.0f} lines/s < minimum {min_burst_lps:,.0f} lines/s")
if rss_mb > max_rss_mb:
    raise SystemExit(f"Tier 2 FAILED: burst peak RSS {rss_mb:.2f}MB > {max_rss_mb}MB")
if burst_alerts < 100:
    raise SystemExit(f"Tier 2 FAILED: expected >= 100 burst alerts, got {burst_alerts}")
PY

echo "[release-stress] Running Tier 3 (full -race test & chaos suite)..."
go test -race -count=1 -timeout 120s ./...

echo "[release-stress] Running Tier 4 (native Go fuzz smoke)..."
go test -run='^$' -fuzz=FuzzNginxAccessParser -fuzztime=3s ./internal/rules

echo "[release-stress] ALL 4 TIERS PASSED."
