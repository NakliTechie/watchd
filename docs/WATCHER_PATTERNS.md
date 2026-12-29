# Detection Patterns Reference

All built-in detection rules in `sec-watcher`. Every alert emits `Verdict` (`CONFIRMED_HOSTILE`, `SUSPICIOUS_VERIFY`, or `INFO`), `Confidence` (`0–100`), and a 1-line `ActionHint`.

## Log Input Types

| Type | Format | Primary Rules |
|---|---|---|
| `http_json` | JSON API request logs (`client_ip`, `method`, `path`, `user_agent`, `headers`, `body`, `event`) | `SPOOF-*`, `SQLI-*`, `IPBIND-*`, `WEBHOOK-01`, `PERSIST-*`, `EGRESS-07`, `IOC-*` |
| `audit_delim` | Pipe-delimited audit lines (`account_id\|\|\|api_key\|\|\|host\|\|\|path\|\|\|ua\|\|\|ip`) | `CANARY-01`, `EGRESS-02`, `EGRESS-08`, `SQLI-*`, `SPRAY-01`, `IOC-*` |
| `audit_csv` | 16-column audit CSV (`client_id,user,key_name,...,ip,status`) | `SQLI-01..03`, `PANEL-01..02`, `PERSIST-01`, `WEBHOOK-01`, `IOC-*` |
| `mysql_slow` | MySQL slow/general query log | `DB-01` |
| `smtp` | Postfix / Exim / MTA auth and relay logs | `SMTP-01`, `SMTP-02` |
| `ssh_auth` | Linux `/var/log/secure` or `/var/log/auth.log` | `SSH-01`, `SSH-02` |

## Rule Catalog

### Honeypot & Indicators of Compromise
- **`CANARY-01` (P0, 100%):** Configured decoy key in `iocs.canary_keys` is touched in any log stream.
- **`IOC-01` (P0):** Known attacker IP from `iocs.attacker_ips`, `attacker_ips_file`, or hot-reloaded rule bundles.
- **`IOC-02` (P0):** Known attacker-planted API key from `iocs.planted_keys`.
- **`IOC-03` (P0):** Leaked internal key from `iocs.leaked_internal_keys` used from a non-allowlisted IP.

### IP Spoofing & Load-Balancer Bypass
- **`SPOOF-01` (P0):** `X-Forwarded-For` second IP does not match `trusted_lb_ips`.
- **`SPOOF-02` (P0):** Forged, loopback, private, or impossible client IP (`1.1.1.1`, `8.8.8.8`, `127.0.0.1`, etc.) from a non-allowlisted source.
- **`SPOOF-03` (P0):** Direct origin request missing `expected_via_header` when `check_lb_via` is enabled.
- **`SPOOF-04` (P0):** Synthetic `/24` subnet burst (`>= slash24_burst_ips_per_min` distinct IPs in 60s).

### SQL Injection & Scanner Probes
- **`SQLI-01` (P0):** `UNION SELECT`, `information_schema`, `HEX()`/`UNHEX()`, `BENCHMARK()`, or boolean tautologies in API paths, bodies, `/logs` query parameters, or audit logs.
- **`SQLI-02` (P0):** Hex-encoded data exfiltration in `APIKey` update fields.
- **`SQLI-03` (P0):** High-velocity `APIKey` `UPDATE` burst (`>= apikey_update_per_min` in 60s).
- **`SQLI-04` (P1):** Known security scanner User-Agent (`sqlmap`, `nuclei`, `nikto`, `ffuf`, `gobuster`, `burp`, `hydra`, `masscan`, `acunetix`).
- **`SQLI-05` (P0):** Time-based blind SQLi (`SLEEP(`, `pg_sleep(`, `WAITFOR DELAY`, `DBMS_PIPE`).

### Account Abuse, Persistence & Exfiltration
- **`IPBIND-01` (P1):** Unknown IP rejected across `>= ipbind_accounts_per_24h` accounts in 24h.
- **`IPBIND-02` (P1):** IP-binding rejection on a configured `tier0_accounts` user or leaked key.
- **`SPRAY-01` (P1/P0):** Single non-allowlisted IP touching `>= spray_accounts_per_10m` accounts in 10m (escalates to P0 at `>= 20`).
- **`PANEL-01` (P0):** Single IP viewing integration credentials across `>= smtp_views_accounts_per_1h` accounts in 1h.
- **`PANEL-02` (P0):** Single IP modifying 2FA across `>= twofa_accounts_per_1h` accounts in 1h.
- **`PERSIST-01` (P0):** Identical API key name created across `>= same_key_name_accounts_per_24h` accounts in 24h.
- **`PERSIST-02` (P0):** Domain matching `iocs.sensitive_domains` added via `POST .../domains`.
- **`PERSIST-03` (P0):** Synthetic probe domain (`probe*`, `totallyfake`, `poc*`) added via `POST .../domains`.
- **`PERSIST-06` (P1):** `On-Behalf-Of` sub-account impersonation header from a non-allowlisted IP.
- **`PERSIST-07` (P0):** Request or audit line matching configured `iocs.campaign_patterns`.
- **`WEBHOOK-01` (P0):** Webhook creation or edit pointing to a raw IP or disposable relay (`ngrok`, `webhook.site`, `pipedream.net`, `requestbin`, `oast.*`, `interact.sh`, `burpcollaborator`) or modifying a Tier-0 account.
- **`EGRESS-02` (P1):** Multi-account `/mail/send` spraying (`>= mail_send_accounts_per_1h` accounts in 1h).
- **`EGRESS-07` (P0):** Spoofed `from.email` matching `iocs.sensitive_domains` on `/mail/send`.
- **`EGRESS-08` (P0/P1):** Mass `/logs` scraping via large `limit`, incrementing `offset=` pagination, high request rate, or wide historical date sweeps.

### SMTP & SSH
- **`SMTP-01` (P1):** Failed SMTP auth burst (`>= smtp_auth_fails_per_5m` in 5m).
- **`SMTP-02` (P0):** Successful SMTP auth from an attacker IP, on a Tier-0 account, or across `>= smtp_users_per_ip_per_1h` distinct usernames in 1h.
- **`SSH-01` (P1):** Failed SSH login burst (`>= ssh_auth_fails_per_5m` in 5m).
- **`SSH-02` (P0):** Accepted SSH login for a configured `iocs.rogue_users` account or from a known attacker IP.

### Database Spikes (`internal/dbmon`)
- **`DB-01` (P0/P1):** MySQL slow-log `Rows_examined` spike, slow-query rate burst, or dangerous SQL (`information_schema`, `INTO OUTFILE`, `LOAD_FILE`).
- **`DB-02` (P0/P1):** `SHOW GLOBAL STATUS` QPS spike or `Bytes_sent` MB/min spike.
- **`DB-03` (P1):** `SHOW GLOBAL STATUS` `Threads_connected` spike.

### Linux Host Egress & Integrity (`internal/hostmon`)
- **`HOST-01` (P0):** `/proc/net/dev` outbound TX MB/min spike above baseline and floor.
- **`HOST-02` (P0):** Unexpected `ESTABLISHED` outbound TCP connection to an unallowlisted public IP (when `strict_no_external_tcp` is true).
- **`HOST-03` (P1):** Burst of distinct external outbound IPs in 5m.
- **`HOST-04` (P0):** Malicious MySQL UDF `.so` plugin (`udf_sys_exec`, `sys_exec`, `lib_mysqludf`, etc.) or new/modified `.so` in MySQL plugin directories.
- **`HOST-05` (P0):** New, modified, or rogue-pattern webshell (`.php`, `.phtml`, `.jsp`, `.sh`) or cron file in watched directories.
- **`HOST-06` (P0):** New, modified, or rogue-pattern SSH `authorized_keys` or `/etc/passwd` entries.
- **`HOST-07` (P0):** Process executing from `/tmp` or `/dev/shm`, or opening `/proc/<protected_pid>/mem`.
- **`HOST-08` (P0):** Non-system process querying cloud instance metadata (`169.254.169.254` or `metadata.google.internal`).
