package rules

import (
	"encoding/base64"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/atrium-solutions/watchd/internal/alert"
)

var (
	reSQLFoothold   = regexp.MustCompile(`(?i)\b(create\s+(?:user|login|role)|alter\s+(?:role|login|server\s+role)\s+.*(?:sysadmin|admin|superuser)|grant\s+all|xp_cmdshell|sp_configure\s+.*xp_cmdshell|copy\s+.*\s+to\s+program|into\s+(?:outfile|dumpfile))\b`)
	reForgottenPath = regexp.MustCompile(`(?i)/(?:provision|legacy|internal|admin|setup|debug|v0|migrate)(?:/|\?|$)`)
	reBase64Token   = regexp.MustCompile(`[A-Za-z0-9+/]{16,}={0,2}`)
	reUserIDParam   = regexp.MustCompile(`(?i)(?:user_id|userid|username|account_id|login)=([^&\s]+)`)
	reAIConfigProbe = regexp.MustCompile(`(?i)/(?:\.claude/(?:\.credentials\.json|settings(?:\.local)?\.json)|\.claude\.json|\.config/claude/\.credentials\.json|\.codex/auth\.json|\.mcp\.json|\.cursor/(?:mcp\.json|rules/)|\.vscode/mcp\.json|\.gemini/(?:settings|oauth_creds)\.json)`)
	reWebExploit    = regexp.MustCompile(`(?i)(?:/\.env(?:\.|$)|/\.git/(?:config|HEAD)|\.\./|\$\{jndi:|\{\{[^}]{1,32}\}\})`)
	reAIReaderUA    = regexp.MustCompile(`(?i)(?:claude-user|claudebot|anthropic-ai|chatgpt-user|gptbot|perplexitybot|oai-searchbot|webfetch)`)
	reRegistryWrite = regexp.MustCompile(`(?i)^/v2/[^/]+(?:/[^/]+)?/(?:blobs/uploads|manifests)(?:/|$)`)
	reAOFWebProbe   = regexp.MustCompile(`(?i)(?:downloads/\.artex_probe_[0-9a-f]+/artex_probe\.txt|x-artex-auth|artex_token=)`)
)

// parseNginxCombined extracts ip, method, rawPath, status, and user-agent from a standard
// Nginx/Apache combined access log line without regex backtracking.
func parseNginxCombined(line string) (ip, method, rawPath, status, ua string, ok bool) {
	line = strings.TrimSpace(line)
	sp1 := strings.IndexByte(line, ' ')
	if sp1 <= 0 {
		return "", "", "", "", "", false
	}
	ip = line[:sp1]

	// Skip " - - [timestamp] \""
	q1 := strings.IndexByte(line[sp1:], '"')
	if q1 < 0 {
		return "", "", "", "", "", false
	}
	reqStart := sp1 + q1 + 1
	q2 := strings.IndexByte(line[reqStart:], '"')
	if q2 <= 0 {
		return "", "", "", "", "", false
	}
	req := line[reqStart : reqStart+q2]
	mEnd := strings.IndexByte(req, ' ')
	if mEnd <= 0 {
		return "", "", "", "", "", false
	}
	method = req[:mEnd]
	for i := 0; i < len(method); i++ {
		if method[i] < 'A' || method[i] > 'Z' {
			return "", "", "", "", "", false
		}
	}
	pRest := req[mEnd+1:]
	pEnd := strings.IndexByte(pRest, ' ')
	if pEnd <= 0 {
		return "", "", "", "", "", false
	}
	rawPath = pRest[:pEnd]

	afterReq := strings.TrimLeft(line[reqStart+q2+1:], " ")
	if len(afterReq) < 3 {
		return "", "", "", "", "", false
	}
	status = afterReq[:3]
	if status[0] < '0' || status[0] > '9' || status[1] < '0' || status[1] > '9' || status[2] < '0' || status[2] > '9' {
		return "", "", "", "", "", false
	}
	if len(afterReq) > 3 && afterReq[3] != ' ' {
		return "", "", "", "", "", false
	}

	// Optional: size "referer" "user-agent"
	rest := afterReq[3:]
	if r1 := strings.IndexByte(rest, '"'); r1 >= 0 {
		rest = rest[r1+1:]
		if r2 := strings.IndexByte(rest, '"'); r2 >= 0 {
			rest = rest[r2+1:]
			if u1 := strings.IndexByte(rest, '"'); u1 >= 0 {
				rest = rest[u1+1:]
				if u2 := strings.IndexByte(rest, '"'); u2 >= 0 {
					ua = rest[:u2]
				}
			}
		}
	}
	return ip, method, rawPath, status, ua, true
}

// ProcessNginxAccessLine parses generic Nginx/Apache combined access logs for early web-tier probes.
func (e *Engine) ProcessNginxAccessLine(line string) {
	e.linesScanned.Add(1)
	ip, method, rawPath, status, ua, ok := parseNginxCombined(line)
	if !ok {
		return
	}
	if e.isAllowlisted(ip) {
		return
	}

	e.evalCustomRegexes("nginx_access", line)

	// Parse clean URL path (without query) for safe alerting and path-only checks.
	cleanPath := rawPath
	rawQuery := ""
	if idx := strings.IndexByte(rawPath, '?'); idx >= 0 {
		cleanPath = rawPath[:idx]
		rawQuery = rawPath[idx+1:]
	}
	decodedPath := rawPath
	if strings.IndexByte(rawPath, '%') >= 0 || strings.IndexByte(rawPath, '+') >= 0 {
		if d, err := url.QueryUnescape(rawPath); err == nil && d != "" {
			decodedPath = d
		}
	}
	decodedPathOnly := cleanPath
	if strings.IndexByte(cleanPath, '%') >= 0 {
		if d, err := url.PathUnescape(cleanPath); err == nil && d != "" {
			decodedPathOnly = d
		}
	}

	baseMeta := func() map[string]string {
		return map[string]string{
			"ip":     ip,
			"method": method,
			"path":   cleanPath,
			"status": status,
		}
	}

	if e.isAttackerIP(ip) {
		e.disp.Emit(alert.Event{
			RuleID:   "NGINX-IOC-IP",
			Severity: "P0",
			Title:    fmt.Sprintf("Known attacker IP %s hit %s %s (HTTP %s)", ip, method, cleanPath, status),
			Details:  fmt.Sprintf("source=nginx_access ip=%s status=%s ua=%q", ip, status, ua),
			DedupKey: ip + "|" + cleanPath,
			Meta:     baseMeta(),
		})
	}

	// Direct or base64-encoded SQLi in request URL/query (only base64-decode query parameters, not REST path IDs)
	sqliFound := reSQLi.MatchString(decodedPath) || reSQLFoothold.MatchString(decodedPath)
	if !sqliFound && rawQuery != "" {
		decodedQuery := rawQuery
		if strings.IndexByte(rawQuery, '%') >= 0 || strings.IndexByte(rawQuery, '+') >= 0 {
			if dq, err := url.QueryUnescape(rawQuery); err == nil && dq != "" {
				decodedQuery = dq
			}
		}
		for _, tok := range reBase64Token.FindAllString(decodedQuery, 4) {
			if raw, err := base64.StdEncoding.DecodeString(tok); err == nil {
				s := string(raw)
				if reSQLi.MatchString(s) || reSQLFoothold.MatchString(s) {
					sqliFound = true
					break
				}
			}
		}
	}
	if sqliFound {
		e.disp.Emit(alert.Event{
			RuleID:   "NGINX-SQLI-PROBE",
			Severity: "P0",
			Title:    fmt.Sprintf("SQL injection / DDL probe from %s on %s", ip, cleanPath),
			Details:  fmt.Sprintf("source=nginx_access ip=%s method=%s status=%s", ip, method, status),
			DedupKey: ip + "|sqli|" + cleanPath,
			Meta:     baseMeta(),
		})
		e.recordTactic(ip, "sqli", time.Now().UTC())
	}

	// High-volume failed auth attempts against a single user_id (dedicated 5m window)
	if rawQuery != "" && (status == "401" || status == "403" || status == "429") {
		if um := reUserIDParam.FindStringSubmatch(decodedPath); um != nil {
			uid := strings.ToLower(um[1])
			e.mu.Lock()
			now := time.Now().UTC()
			if len(e.nginxUserFails) < e.maxMapSize || e.nginxUserFails[uid] != nil {
				times := append(e.nginxUserFails[uid], now)
				cutoff := now.Add(-5 * time.Minute)
				kept := times[:0]
				for _, t := range times {
					if t.After(cutoff) {
						kept = append(kept, t)
					}
				}
				e.nginxUserFails[uid] = kept
				count := len(kept)
				e.mu.Unlock()
				thresh := e.cfg.Thresholds.SSHAuthFailsPer5m
				if thresh <= 0 {
					thresh = 15
				}
				if count >= thresh {
					bfMeta := baseMeta()
					bfMeta["user_id"] = alert.MaskSecret(uid)
					e.disp.Emit(alert.Event{
						RuleID:   "NGINX-USER-BRUTEFORCE",
						Severity: "P0",
						Title:    fmt.Sprintf("High-volume brute-force burst (%d failed attempts in 5m) against single user_id on %s", count, cleanPath),
						Details:  fmt.Sprintf("source=nginx_access ip=%s user_id_hash=%s status=%s", ip, alert.MaskSecret(uid), status),
						DedupKey: "uid-bf|" + uid,
						Meta:     bfMeta,
					})
				}
			} else {
				e.mu.Unlock()
			}
		}
		e.recordAuthFailureRhythm(ip, "nginx_access", time.Now().UTC())
	}

	if strings.IndexByte(decodedPathOnly, '.') >= 0 && reAIConfigProbe.MatchString(decodedPathOnly) {
		sev := "P1"
		title := fmt.Sprintf("AI assistant credential/MCP config probe from %s on %s (HTTP %s)", ip, cleanPath, status)
		if status == "200" && method != "HEAD" {
			sev = "P0"
			title = fmt.Sprintf("AI assistant credential/MCP config returned HTTP 200 to %s on %s — verify exposure and rotate tokens", ip, cleanPath)
		}
		e.disp.Emit(alert.Event{
			RuleID:   "NGINX-AI-CONFIG-PROBE",
			Severity: sev,
			Title:    title,
			Details:  fmt.Sprintf("source=nginx_access ip=%s method=%s status=%s ua=%q", ip, method, status, ua),
			DedupKey: ip + "|aiconf|" + cleanPath + "|" + status,
			Meta:     baseMeta(),
		})
		e.recordTactic(ip, "ai_config_probe", time.Now().UTC())
	}

	// Offensive framework reconnaissance URI / header marker probe
	if reAOFWebProbe.MatchString(decodedPath) || strings.Contains(strings.ToLower(line), "x-artex-auth") {
		e.disp.Emit(alert.Event{
			RuleID:   "NGINX-AOF-PROBE",
			Severity: "P0",
			Title:    fmt.Sprintf("Agentic offensive framework probe from %s on %s (HTTP %s)", ip, cleanPath, status),
			Details:  fmt.Sprintf("source=nginx_access ip=%s method=%s status=%s ua=%q", ip, method, status, ua),
			DedupKey: ip + "|aofprobe|" + cleanPath,
			Meta:     baseMeta(),
		})
		e.recordTactic(ip, "aof_probe", time.Now().UTC())
	}

	// Container registry write/upload probe (POST/PUT/PATCH /v2/*/blobs/uploads or /manifests)
	if (method == "POST" || method == "PUT" || method == "PATCH") && strings.HasPrefix(decodedPathOnly, "/v2/") && reRegistryWrite.MatchString(decodedPathOnly) {
		e.disp.Emit(alert.Event{
			RuleID:   "NGINX-REGISTRY-WRITE",
			Severity: "P0",
			Title:    fmt.Sprintf("Unauthorized container registry write probe (%s %s) from %s (HTTP %s)", method, cleanPath, ip, status),
			Details:  fmt.Sprintf("source=nginx_access ip=%s method=%s status=%s ua=%q", ip, method, status, ua),
			DedupKey: ip + "|regwrite|" + cleanPath,
			Meta:     baseMeta(),
		})
		e.recordTactic(ip, "registry_write", time.Now().UTC())
	}

	// Fast-path pre-filter: only run web-exploit regex when path/query contains '.', '{', or '$'
	if strings.ContainsAny(decodedPath, ".{$") && reWebExploit.MatchString(decodedPath) {
		sev := "P1"
		if status == "200" && method != "HEAD" {
			sev = "P0"
		}
		e.disp.Emit(alert.Event{
			RuleID:   "NGINX-WEB-EXPLOIT",
			Severity: sev,
			Title:    fmt.Sprintf("Web exploit / secret-file probe from %s on %s (HTTP %s)", ip, cleanPath, status),
			Details:  fmt.Sprintf("source=nginx_access ip=%s method=%s status=%s", ip, method, status),
			DedupKey: ip + "|webexp|" + cleanPath + "|" + status,
			Meta:     baseMeta(),
		})
		e.recordTactic(ip, "web_exploit", time.Now().UTC())
	}

	// Per-IP 4xx/5xx burst detector (catches browser-UA fuzzers; zero work on 2xx/3xx)
	if len(status) == 3 && (status[0] == '4' || status[0] == '5') {
		e.mu.Lock()
		now := time.Now().UTC()
		if len(e.nginx4xxTimes) < e.maxMapSize || e.nginx4xxTimes[ip] != nil {
			times := append(e.nginx4xxTimes[ip], now)
			cutoff := now.Add(-1 * time.Minute)
			kept := times[:0]
			for _, t := range times {
				if t.After(cutoff) {
					kept = append(kept, t)
				}
			}
			e.nginx4xxTimes[ip] = kept
			count := len(kept)
			e.mu.Unlock()
			thresh := e.cfg.Thresholds.Nginx4xxBurstPerMin
			if thresh <= 0 {
				thresh = 30
			}
			if count >= thresh {
				e.disp.Emit(alert.Event{
					RuleID:   "NGINX-4XX-BURST",
					Severity: "P1",
					Title:    fmt.Sprintf("High-rate HTTP 4xx/5xx scan burst (%d/min) from %s", count, ip),
					Details:  fmt.Sprintf("source=nginx_access ip=%s latest_path=%s status=%s", ip, cleanPath, status),
					DedupKey: "4xx|" + ip,
					Meta:     baseMeta(),
				})
			}
		} else {
			e.mu.Unlock()
		}
	}

	if reBadUA.MatchString(ua) {
		e.disp.Emit(alert.Event{
			RuleID:   "NGINX-SCANNER-UA",
			Severity: "P1",
			Title:    fmt.Sprintf("Offensive scanner UA from %s on %s", ip, cleanPath),
			Details:  fmt.Sprintf("source=nginx_access ip=%s status=%s ua=%q", ip, status, ua),
			DedupKey: ip + "|ua",
			Meta:     baseMeta(),
		})
		e.recordTactic(ip, "scanner_ua", time.Now().UTC())
	} else if ua != "" && reAIReaderUA.MatchString(ua) && (reForgottenPath.MatchString(decodedPathOnly) || e.hasPriorTactic(ip)) {
		sev := "P1"
		if e.hasPriorTactic(ip) {
			sev = "P0"
		}
		e.disp.Emit(alert.Event{
			RuleID:   "NGINX-AI-READER-PROBE",
			Severity: sev,
			Title:    fmt.Sprintf("AI-agent web-reader UA (%q) probing %s from %s (HTTP %s)", ua, cleanPath, ip, status),
			Details:  fmt.Sprintf("source=nginx_access ip=%s method=%s status=%s ua=%q", ip, method, status, ua),
			DedupKey: ip + "|aireader|" + cleanPath,
			Meta:     baseMeta(),
		})
		e.recordTactic(ip, "ai_reader", time.Now().UTC())
	} else if (status == "401" || status == "403" || status == "404" || status == "500") && reForgottenPath.MatchString(decodedPathOnly) {
		e.disp.Emit(alert.Event{
			RuleID:   "NGINX-ZOMBIE-PROBE",
			Severity: "P1",
			Title:    fmt.Sprintf("Probing on sensitive/forgotten route %s from %s (HTTP %s)", cleanPath, ip, status),
			Details:  fmt.Sprintf("source=nginx_access ip=%s method=%s status=%s", ip, method, status),
			DedupKey: ip + "|zombie|" + cleanPath,
			Meta:     baseMeta(),
		})
		e.recordTactic(ip, "zombie_probe", time.Now().UTC())
	}
}

// recordTactic tracks distinct attack tactic families per IP over a 15-minute sliding window.
// When >= 3 distinct tactics fire on the same source IP, it escalates to P0 CORR-MULTI-TACTIC.
func (e *Engine) recordTactic(ip, tactic string, now time.Time) {
	if ip == "" || tactic == "" {
		return
	}
	e.mu.Lock()
	ws := e.ipTactics[ip]
	if ws == nil {
		if len(e.ipTactics) >= e.maxMapSize {
			e.mu.Unlock()
			return
		}
		ws = newWindowSet()
		e.ipTactics[ip] = ws
	}
	ws.prune(now.Add(-15 * time.Minute))
	ws.touch(tactic, now)
	count := len(ws.entries)
	var tactics []string
	if count >= 3 {
		tactics = make([]string, 0, count)
		for k := range ws.entries {
			tactics = append(tactics, k)
		}
		sort.Strings(tactics)
	}
	e.mu.Unlock()

	if count >= 3 {
		e.disp.Emit(alert.Event{
			RuleID:   "CORR-MULTI-TACTIC",
			Severity: "P0",
			Title:    fmt.Sprintf("Multi-tactic attack sequence (%d distinct tactics in 15m) from %s", count, ip),
			Details:  fmt.Sprintf("ip=%s tactics=%s", ip, strings.Join(tactics, ",")),
			DedupKey: "corr-multi|" + ip,
			Meta:     map[string]string{"ip": ip, "tactics": strings.Join(tactics, ",")},
		})
	}
}

func (e *Engine) hasPriorTactic(ip string) bool {
	if ip == "" {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	ws := e.ipTactics[ip]
	if ws == nil {
		return false
	}
	ws.prune(time.Now().UTC().Add(-15 * time.Minute))
	return len(ws.entries) > 0
}

// recordAuthFailureRhythm detects low-jitter, fixed-rhythm password sprays (>= 6 auth failures
// from one IP within 10m with mean interval >= 3s and standard deviation < 1.5s).
func (e *Engine) recordAuthFailureRhythm(ip, source string, now time.Time) {
	if ip == "" {
		return
	}
	e.mu.Lock()
	if len(e.rhythmFails) >= e.maxMapSize && e.rhythmFails[ip] == nil {
		e.mu.Unlock()
		return
	}
	times := append(e.rhythmFails[ip], now)
	cutoff := now.Add(-10 * time.Minute)
	kept := times[:0]
	for _, t := range times {
		if !t.Before(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) > 32 {
		kept = kept[len(kept)-32:]
	}
	e.rhythmFails[ip] = kept
	var snapshot []time.Time
	if len(kept) >= 6 {
		snapshot = append([]time.Time(nil), kept...)
	}
	e.mu.Unlock()

	if len(snapshot) < 6 {
		return
	}
	n := len(snapshot) - 1
	deltas := make([]float64, n)
	var sum float64
	for i := 0; i < n; i++ {
		d := snapshot[i+1].Sub(snapshot[i]).Seconds()
		if d < 0 {
			return
		}
		deltas[i] = d
		sum += d
	}
	mean := sum / float64(n)
	if mean < 3.0 {
		return
	}
	var sqDiff float64
	for _, d := range deltas {
		diff := d - mean
		sqDiff += diff * diff
	}
	stddev := math.Sqrt(sqDiff / float64(n))
	if stddev < 1.5 {
		e.disp.Emit(alert.Event{
			RuleID:   "SPRAY-RHYTHM-01",
			Severity: "P1",
			Title:    fmt.Sprintf("Fixed-rhythm automated auth spray from %s (%d failures, mean=%.1fs, stddev=%.2fs)", ip, len(snapshot), mean, stddev),
			Details:  fmt.Sprintf("source=%s ip=%s failures=%d mean_interval_s=%.2f stddev_s=%.2f", source, ip, len(snapshot), mean, stddev),
			DedupKey: "rhythm|" + ip,
			Meta:     map[string]string{"ip": ip, "source": source},
		})
	}
}

// ProcessSQLErrorLogLine detects database foothold and privilege escalation attempts in SQL error and audit logs.
func (e *Engine) ProcessSQLErrorLogLine(line string) {
	e.linesScanned.Add(1)
	e.evalCustomRegexes("sql_errorlog", line)
	if !reSQLFoothold.MatchString(line) {
		return
	}
	match := reSQLFoothold.FindString(line)
	ip := ""
	if m := reIPv4.FindStringSubmatch(line); m != nil {
		ip = m[1]
	}
	meta := map[string]string{
		"asset": "db:sql_errorlog",
		"match": strings.ToLower(match),
	}
	if ip != "" {
		meta["ip"] = ip
	}
	e.disp.Emit(alert.Event{
		RuleID:   "SQL-DB-FOOTHOLD",
		Severity: "P0",
		Title:    fmt.Sprintf("Database foothold / DDL escalation detected (%s)", strings.TrimSpace(match)),
		Details:  fmt.Sprintf("source=sql_errorlog ip=%s match=%q", ip, match),
		DedupKey: ip + "|" + strings.ToLower(match),
		Meta:     meta,
	})
}

// ProcessSyslogLine detects Linux kernel eBPF rootkit warnings (bpf_probe_write_user) in syslog / kern.log.
func (e *Engine) ProcessSyslogLine(line string) {
	e.linesScanned.Add(1)
	e.evalCustomRegexes("syslog", line)
	if strings.Contains(line, "bpf_probe_write_user") {
		e.disp.Emit(alert.Event{
			RuleID:   "KERN-BPF-ROOTKIT",
			Severity: "P0",
			Title:    "Kernel Warning: bpf_probe_write_user Attached (eBPF Rootkit Indicator)",
			Details:  fmt.Sprintf("source=syslog line=%q", strings.TrimSpace(line)),
			DedupKey: "kern-bpf-write-user",
			Meta:     map[string]string{"asset": "kernel:syslog"},
		})
	}
}
