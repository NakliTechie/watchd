# DRIVER.md — `watchd` Agent Contract (§0)

Tier: **Tool** (single static Go + CO-RE eBPF binary, local disk, no server, no telemetry).

## §0 Agent Contract

An automated agent driving `watchd` operates strictly through the single CLI core declared in `watchd manifest` (`two doors, one core`).

### 1. Discovery
- Run `watchd manifest` to retrieve the machine-readable JSON catalog of every CLI-dispatchable command, its flags, whether it mutates state, whether it requires root, and whether it is delegable.
- Run `watchd validate -config <path> -rules <dir>` before proposing or deploying any configuration or rule bundle change.

### 2. Delegable (Agent-Safe) Operations
Agents may run these commands autonomously in staging, CI, or offline analysis:
- `watchd scan` (stdout-only unless `-notify` is explicitly approved by the operator)
- `watchd hunt` (offline log/archive IOC correlation)
- `watchd validate` (strict config & regex compilation check)
- `watchd status` (read-only status JSON)
- `watchd sync-feeds`, `watchd import-sigma`, `watchd gen-decoy` (into staging/CI output paths)
- `watchd manifest`, `watchd version`

### 3. Non-Delegable (Person-Only) Acts
The following acts are explicitly **person-only** and MUST never be executed by an agent without direct operator confirmation:
- `watchd run` on a production host (privileged root daemon with eBPF hooks)
- `watchd reload` targeting a live production PID
- `watchd test-alert` or `watchd scan -notify` firing external Slack/Email/SMS/SNS/PubSub webhooks
- Editing `self_defense.heartbeat_url`, creating `/run/watchd/maintenance`, disabling `HOST-*` sensors, or modifying `deploy/watchd.service` on a live host

### 4. Exit Codes & Determinism
- `0`: success / valid config / clean `SIGTERM` shutdown (`<= 3 s` bounded sink drain).
- `1`: validation failure, unknown flag/subcommand, or runtime error.
- All offline commands (`scan`, `hunt`, `validate`, `status`, `manifest`) emit deterministic JSON or structured lines on stdout and diagnostics on stderr.
