package rules

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/atrium-solutions/watchd/internal/alert"
)

var (
	reNginxCombined = regexp.MustCompile(`^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)\s+[^"]+"\s+(\d{3})\s+\S+(?:\s+"[^"]*"\s+"([^"]*)")?`)
	reSQLFoothold   = regexp.MustCompile(`(?i)\b(create\s+(?:user|login|role)|alter\s+(?:role|login|server\s+role)\s+.*(?:sysadmin|admin|superuser)|grant\s+all|xp_cmdshell|sp_configure\s+.*xp_cmdshell|copy\s+.*\s+to\s+program|into\s+(?:outfile|dumpfile))\b`)
	reForgottenPath = regexp.MustCompile(`(?i)/(?:provision|legacy|internal|admin|setup|debug|v0|migrate)(?:/|\?|$)`)
	reBase64Token   = regexp.MustCompile(`[A-Za-z0-9+/]{16,}={0,2}`)
	reUserIDParam   = regexp.MustCompile(`(?i)(?:user_id|userid|username|account_id|login)=([^&\s]+)`)
	reAIConfigProbe = regexp.MustCompile(`(?i)/(?:\.claude/(?:\.credentials\.json|settings(?:\.local)?\.json)|\.config/claude/\.credentials\.json|\.mcp\.json|\.cursor/(?:mcp\.json|rules/)|\.vscode/mcp\.json|\.gemini/settings\.json)`)
)

// ProcessNginxAccessLine parses generic Nginx/Apache combined access logs (Stage 1-4 early web-tier sensor).
func (e *Engine) ProcessNginxAccessLine(line string) {
	e.linesScanned.Add(1)
	m := reNginxCombined.FindStringSubmatch(strings.TrimSpace(line))
	if m == nil {
		return
	}
	ip, method, rawPath, status, ua := m[1], m[3], m[4], m[5], m[6]
	if e.allowIPs[ip] {
		return
	}

	decodedPath, _ := url.QueryUnescape(rawPath)
	if decodedPath == "" {
		decodedPath = rawPath
	}
	meta := map[string]string{
		"ip":     ip,
		"method": method,
		"path":   rawPath,
		"status": status,
	}

	if e.attackerIPs[ip] {
		e.disp.Emit(alert.Event{
			RuleID:   "NGINX-IOC-IP",
			Severity: "P0",
			Title:    fmt.Sprintf("Known attacker IP %s hit %s %s (HTTP %s)", ip, method, rawPath, status),
			Details:  fmt.Sprintf("source=nginx_access ip=%s status=%s ua=%q", ip, status, ua),
			DedupKey: ip + "|" + rawPath,
			Meta:     meta,
		})
	}

	// Direct or base64-encoded SQLi in request URL/query
	sqliFound := reSQLi.MatchString(decodedPath) || reSQLFoothold.MatchString(decodedPath)
	if !sqliFound {
		for _, tok := range reBase64Token.FindAllString(decodedPath, 4) {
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
			Title:    fmt.Sprintf("SQL injection / DDL probe from %s on %s", ip, rawPath),
			Details:  fmt.Sprintf("source=nginx_access ip=%s method=%s status=%s", ip, method, status),
			DedupKey: ip + "|sqli|" + rawPath,
			Meta:     meta,
		})
	}

	// Scanner UA or probing forgotten/provisioning routes
	if um := reUserIDParam.FindStringSubmatch(decodedPath); um != nil && (status == "401" || status == "403" || status == "429") {
		uid := strings.ToLower(um[1])
		e.mu.Lock()
		now := time.Now().UTC()
		times := append(e.keyUpdTimes["uid:"+uid], now)
		cutoff := now.Add(-5 * time.Minute)
		kept := times[:0]
		for _, t := range times {
			if t.After(cutoff) {
				kept = append(kept, t)
			}
		}
		e.keyUpdTimes["uid:"+uid] = kept
		count := len(kept)
		e.mu.Unlock()
		thresh := e.cfg.Thresholds.SSHAuthFailsPer5m
		if thresh <= 0 {
			thresh = 15
		}
		if count >= thresh {
			meta["user_id"] = alert.MaskSecret(uid)
			e.disp.Emit(alert.Event{
				RuleID:   "NGINX-USER-BRUTEFORCE",
				Severity: "P0",
				Title:    fmt.Sprintf("High-volume brute-force burst (%d failed attempts in 5m) against single user_id on %s", count, rawPath),
				Details:  fmt.Sprintf("source=nginx_access ip=%s user_id_hash=%s status=%s", ip, alert.MaskSecret(uid), status),
				DedupKey: "uid-bf|" + uid,
				Meta:     meta,
			})
		}
	}

	if reAIConfigProbe.MatchString(decodedPath) {
		sev := "P1"
		title := fmt.Sprintf("AI assistant credential/MCP config probe from %s on %s (HTTP %s)", ip, rawPath, status)
		if status == "200" {
			sev = "P0"
			title = fmt.Sprintf("AI assistant credential/MCP config EXPOSED (HTTP 200) to %s on %s — rotate tokens", ip, rawPath)
		}
		e.disp.Emit(alert.Event{
			RuleID:   "NGINX-AI-CONFIG-PROBE",
			Severity: sev,
			Title:    title,
			Details:  fmt.Sprintf("source=nginx_access ip=%s method=%s status=%s ua=%q", ip, method, status, ua),
			DedupKey: ip + "|aiconf|" + rawPath + "|" + status,
			Meta:     meta,
		})
	}

	if reBadUA.MatchString(ua) {
		e.disp.Emit(alert.Event{
			RuleID:   "NGINX-SCANNER-UA",
			Severity: "P1",
			Title:    fmt.Sprintf("Offensive scanner UA from %s on %s", ip, rawPath),
			Details:  fmt.Sprintf("source=nginx_access ip=%s status=%s ua=%q", ip, status, ua),
			DedupKey: ip + "|ua",
			Meta:     meta,
		})
	} else if reForgottenPath.MatchString(decodedPath) && (status == "401" || status == "403" || status == "404" || status == "500") {
		e.disp.Emit(alert.Event{
			RuleID:   "NGINX-ZOMBIE-PROBE",
			Severity: "P1",
			Title:    fmt.Sprintf("Probing on sensitive/forgotten route %s from %s (HTTP %s)", rawPath, ip, status),
			Details:  fmt.Sprintf("source=nginx_access ip=%s method=%s status=%s", ip, method, status),
			DedupKey: ip + "|zombie|" + rawPath,
			Meta:     meta,
		})
	}
}

// ProcessSQLErrorLogLine detects Stage 5 database foothold / privilege escalation attempts in SQL error & audit logs.
func (e *Engine) ProcessSQLErrorLogLine(line string) {
	e.linesScanned.Add(1)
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
