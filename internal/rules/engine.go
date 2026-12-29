package rules

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NakliTechie/sec-watcher/internal/alert"
	"github.com/NakliTechie/sec-watcher/internal/config"
)

var (
	reSQLi        = regexp.MustCompile(`(?i)(union\s+select|information_schema|unhex\s*\(|hex\s*\(|benchmark\s*\(|sleep\s*\(|pg_sleep\s*\(|waitfor\s+delay|dbms_pipe|'\s*(or|and)\s*['\d\w]+=)`)
	reBadUA       = regexp.MustCompile(`(?i)(sqlmap|nuclei|nikto|ffuf|gobuster|burp|hydra|masscan|acunetix)`)
	reProbeDomain = regexp.MustCompile(`(?i)(probe\d+|totallyfake|poc\d+|zzqqxx)`)
	reNumericHex  = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	reAuditDelim  = regexp.MustCompile(`(\d+)\|\|\|([^|]*)\|\|\|[^|]*\|\|\|([^|]*)\|\|\|([^|]*)\|\|\|([^|"\}\s]+)`)
	reFromEmail   = regexp.MustCompile(`(?i)"from"\s*:\s*\{\s*"email"\s*:\s*"([^"]+)"`)
	reWebhookURL  = regexp.MustCompile(`(?i)(https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|ngrok\.|webhook\.site|pipedream\.net|requestbin|oast\.|interact\.sh|burpcollaborator)`)
	reIPv4        = regexp.MustCompile(`\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b`)
	reSMTPUser    = regexp.MustCompile(`(?i)(?:sasl_username|user|username)=([a-zA-Z0-9._@+-]+)`)
	reSSHAccept   = regexp.MustCompile(`Accepted\s+(?:publickey|password|keyboard-interactive)\s+for\s+(\S+)\s+from\s+(\d{1,3}(?:\.\d{1,3}){3})`)
	reSSHFail     = regexp.MustCompile(`(?:Failed password|Invalid user).*?from\s+(\d{1,3}(?:\.\d{1,3}){3})`)
)

type Engine struct {
	cfg              *config.Config
	disp             *alert.Dispatcher
	allowIPs         map[string]bool
	allowCIDRs       []*net.IPNet
	qaAccounts       map[string]bool
	attackerIPs      map[string]bool
	plantedKeys      map[string]bool
	leakedKeys       map[string]bool
	canaryKeys       map[string]bool
	tier0Accts       map[string]bool
	sensitiveDomains []string
	campaignPatterns []*regexp.Regexp
	rogueUsers       map[string]bool
	forgedSet        map[string]bool
	maxMapSize       int

	bundle       atomic.Pointer[CompiledBundle]
	linesScanned atomic.Int64

	mu            sync.Mutex
	slash24Seen   map[string]map[string]time.Time // prefix -> ip -> ts
	ipBindAccts   map[string]map[string]time.Time // ip -> acct -> ts
	sprayAccts    map[string]map[string]time.Time // ip -> cid -> ts
	mailSendAccts map[string]map[string]time.Time // ip -> cid -> ts
	logOffsets    map[string]map[string]time.Time // ip/key -> offset -> ts (5m)
	logRate       map[string][]time.Time          // ip/key -> timestamps (1m)
	smtpAccts     map[string]map[string]time.Time // ip -> cid -> ts
	smtpAuthFails map[string][]time.Time          // ip -> timestamps (5m)
	smtpAuthUsers map[string]map[string]time.Time // ip -> user -> ts (1h)
	sshAuthFails  map[string][]time.Time          // ip -> timestamps (5m)
	twoFAAccts    map[string]map[string]time.Time // ip -> cid -> ts
	keyNameAccts  map[string]map[string]time.Time // keyname -> cid -> ts
	keyUpdTimes   map[string][]time.Time          // cid -> timestamps
}

func New(cfg *config.Config, disp *alert.Dispatcher) *Engine {
	maxCap := cfg.Thresholds.MaxWindowMapEntries
	if maxCap <= 0 {
		maxCap = 10000
	}
	e := &Engine{
		cfg:           cfg,
		disp:          disp,
		allowIPs:      toSet(cfg.Allowlist.IPs),
		qaAccounts:    toSet(cfg.Allowlist.QAAccounts),
		attackerIPs:   toSet(cfg.IOCs.AttackerIPs),
		plantedKeys:   toSet(cfg.IOCs.PlantedKeys),
		leakedKeys:    toSet(cfg.IOCs.LeakedKeys),
		canaryKeys:    toSet(cfg.IOCs.CanaryKeys),
		tier0Accts:    toSet(cfg.IOCs.Tier0Accounts),
		rogueUsers:    toLowerSet(cfg.IOCs.RogueUsers),
		forgedSet:     toSet([]string{"1.1.1.1", "8.8.8.8", "8.8.4.4", "1.2.3.4", "127.0.0.1", "10.0.0.1", "0.0.0.0"}),
		maxMapSize:    maxCap,
		slash24Seen:   make(map[string]map[string]time.Time),
		ipBindAccts:   make(map[string]map[string]time.Time),
		sprayAccts:    make(map[string]map[string]time.Time),
		mailSendAccts: make(map[string]map[string]time.Time),
		logOffsets:    make(map[string]map[string]time.Time),
		logRate:       make(map[string][]time.Time),
		smtpAccts:     make(map[string]map[string]time.Time),
		smtpAuthFails: make(map[string][]time.Time),
		smtpAuthUsers: make(map[string]map[string]time.Time),
		sshAuthFails:  make(map[string][]time.Time),
		twoFAAccts:    make(map[string]map[string]time.Time),
		keyNameAccts:  make(map[string]map[string]time.Time),
		keyUpdTimes:   make(map[string][]time.Time),
	}
	for _, d := range cfg.IOCs.SensitiveDomains {
		if s := strings.ToLower(strings.TrimSpace(d)); s != "" {
			e.sensitiveDomains = append(e.sensitiveDomains, s)
		}
	}
	for _, p := range cfg.IOCs.CampaignPatterns {
		if re, err := regexp.Compile(p); err == nil {
			e.campaignPatterns = append(e.campaignPatterns, re)
		}
	}
	for _, c := range cfg.Allowlist.CIDRs {
		if _, ipnet, err := net.ParseCIDR(strings.TrimSpace(c)); err == nil {
			e.allowCIDRs = append(e.allowCIDRs, ipnet)
		}
	}
	e.bundle.Store(EmptyBundle())
	if cfg.RulesDir != "" {
		_ = e.ReloadRulesDir(cfg.RulesDir)
	}
	return e
}

func (e *Engine) LinesScanned() int64 {
	return e.linesScanned.Load()
}

func (e *Engine) LoadedCustomRules() int {
	b := e.bundle.Load()
	if b == nil {
		return 0
	}
	return len(b.RegexRules)
}

// ReloadRulesDir validates and atomically swaps rules.d/*.json.
// On error, the previous valid bundle stays active and WATCHER-CONFIG-ERR is emitted.
func (e *Engine) ReloadRulesDir(dir string) error {
	cb, err := LoadAndCompileDir(dir)
	if err != nil {
		e.disp.Emit(alert.Event{
			RuleID:   "WATCHER-CONFIG-ERR",
			Severity: "P1",
			Title:    "Rule Bundle Reload Rejected (Kept Last Known Good)",
			Details:  err.Error(),
			DedupKey: dir,
		})
		return err
	}
	e.bundle.Store(cb)
	return nil
}

// StartHotReloader watches RulesDir mtime and optional BundleURL for zero-restart updates.
func (e *Engine) StartHotReloader(ctx context.Context) {
	if e.cfg.RulesDir == "" && e.cfg.BundleURL == "" {
		return
	}
	lastFP := dirFingerprint(e.cfg.RulesDir)
	dirTicker := time.NewTicker(5 * time.Second)
	defer dirTicker.Stop()

	var urlCh <-chan time.Time
	if e.cfg.BundleURL != "" {
		sec := e.cfg.BundlePollSeconds
		if sec < 30 {
			sec = 300
		}
		ut := time.NewTicker(time.Duration(sec) * time.Second)
		defer ut.Stop()
		urlCh = ut.C
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-dirTicker.C:
			if e.cfg.RulesDir == "" {
				continue
			}
			fp := dirFingerprint(e.cfg.RulesDir)
			if fp != lastFP {
				if err := e.ReloadRulesDir(e.cfg.RulesDir); err == nil {
					lastFP = fp
				}
			}
		case <-urlCh:
			if cb, err := FetchAndCompileURL(ctx, e.cfg.BundleURL, e.cfg.BundleSHA256); err == nil {
				e.bundle.Store(cb)
			} else {
				e.disp.Emit(alert.Event{
					RuleID:   "WATCHER-CONFIG-ERR",
					Severity: "P1",
					Title:    "Remote Rule Bundle Poll Failed (Kept Last Known Good)",
					Details:  err.Error(),
					DedupKey: e.cfg.BundleURL,
				})
			}
		}
	}
}

// StartSweeper periodically evicts expired entries across all sliding-window maps to cap RAM < 50 MB.
func (e *Engine) StartSweeper(ctx context.Context) {
	tk := time.NewTicker(60 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			e.SweepExpired(time.Now())
		}
	}
}

func (e *Engine) SweepExpired(now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	pruneOuterMap(e.slash24Seen, now.Add(-2*time.Minute))
	pruneOuterMap(e.ipBindAccts, now.Add(-24*time.Hour))
	pruneOuterMap(e.sprayAccts, now.Add(-15*time.Minute))
	pruneOuterMap(e.mailSendAccts, now.Add(-1*time.Hour))
	pruneOuterMap(e.logOffsets, now.Add(-5*time.Minute))
	pruneOuterMap(e.smtpAccts, now.Add(-1*time.Hour))
	pruneOuterMap(e.smtpAuthUsers, now.Add(-1*time.Hour))
	pruneOuterMap(e.twoFAAccts, now.Add(-1*time.Hour))
	pruneOuterMap(e.keyNameAccts, now.Add(-24*time.Hour))
	pruneTimeSlices(e.logRate, now.Add(-2*time.Minute))
	pruneTimeSlices(e.smtpAuthFails, now.Add(-5*time.Minute))
	pruneTimeSlices(e.sshAuthFails, now.Add(-5*time.Minute))
	pruneTimeSlices(e.keyUpdTimes, now.Add(-2*time.Minute))
}

func (e *Engine) WindowMapSizes() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.slash24Seen) + len(e.ipBindAccts) + len(e.sprayAccts) +
		len(e.mailSendAccts) + len(e.logOffsets) + len(e.logRate) +
		len(e.smtpAccts) + len(e.twoFAAccts) + len(e.keyNameAccts) + len(e.keyUpdTimes)
}

func pruneOuterMap(store map[string]map[string]time.Time, cutoff time.Time) {
	for outer, inner := range store {
		for k, t := range inner {
			if t.Before(cutoff) {
				delete(inner, k)
			}
		}
		if len(inner) == 0 {
			delete(store, outer)
		}
	}
}

func pruneTimeSlices(store map[string][]time.Time, cutoff time.Time) {
	for k, ts := range store {
		keep := ts[:0]
		for _, t := range ts {
			if t.After(cutoff) {
				keep = append(keep, t)
			}
		}
		if len(keep) == 0 {
			delete(store, k)
		} else {
			store[k] = keep
		}
	}
}

func toSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		s = strings.TrimSpace(s)
		if s != "" {
			m[s] = true
		}
	}
	return m
}

func toLowerSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			m[s] = true
		}
	}
	return m
}

func (e *Engine) isAllowlisted(ipStr string) bool {
	if e.allowIPs[ipStr] {
		return true
	}
	b := e.bundle.Load()
	if b != nil && b.AllowIPs[ipStr] {
		return true
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	for _, n := range e.allowCIDRs {
		if n.Contains(ip) {
			return true
		}
	}
	if b != nil {
		for _, n := range b.AllowCIDRs {
			if n.Contains(ip) {
				return true
			}
		}
	}
	return false
}

func (e *Engine) isAttackerIP(ip string) bool {
	if e.attackerIPs[ip] {
		return true
	}
	b := e.bundle.Load()
	return b != nil && b.AttackerIPs[ip]
}

func (e *Engine) isPlantedKey(k string) bool {
	if e.plantedKeys[k] {
		return true
	}
	b := e.bundle.Load()
	return b != nil && b.PlantedKeys[k]
}

func (e *Engine) isLeakedKey(k string) bool {
	if e.leakedKeys[k] {
		return true
	}
	b := e.bundle.Load()
	return b != nil && b.LeakedKeys[k]
}

func (e *Engine) isCanaryKey(k string) bool {
	if e.canaryKeys[k] {
		return true
	}
	b := e.bundle.Load()
	return b != nil && b.CanaryKeys[k]
}

func (e *Engine) isTier0(u string) bool {
	if e.tier0Accts[u] {
		return true
	}
	b := e.bundle.Load()
	return b != nil && b.Tier0Accounts[u]
}

func (e *Engine) isSensitiveDomain(s string) bool {
	low := strings.ToLower(s)
	for _, d := range e.sensitiveDomains {
		if strings.Contains(low, d) {
			return true
		}
	}
	if b := e.bundle.Load(); b != nil {
		for _, d := range b.SensitiveDomains {
			if strings.Contains(low, d) {
				return true
			}
		}
	}
	return false
}

func (e *Engine) matchesCampaign(s string) bool {
	for _, re := range e.campaignPatterns {
		if re.MatchString(s) {
			return true
		}
	}
	if b := e.bundle.Load(); b != nil {
		for _, re := range b.CampaignPatterns {
			if re.MatchString(s) {
				return true
			}
		}
	}
	return false
}

func (e *Engine) isRogueUser(u string) bool {
	low := strings.ToLower(strings.TrimSpace(u))
	if e.rogueUsers[low] {
		return true
	}
	if b := e.bundle.Load(); b != nil && b.RogueUsers[low] {
		return true
	}
	return false
}

func (e *Engine) evalCustomRegexes(logType, line string) {
	b := e.bundle.Load()
	if b == nil || len(b.RegexRules) == 0 {
		return
	}
	for _, cr := range b.RegexRules {
		if cr.Def.LogType != "any" && cr.Def.LogType != logType {
			continue
		}
		if cr.Re.MatchString(line) {
			e.disp.Emit(alert.Event{
				RuleID:   cr.Def.ID,
				Severity: cr.Def.Severity,
				Title:    cr.Def.Title,
				Details:  trunc(line, 200),
				DedupKey: cr.Def.ID,
			})
		}
	}
}

func (e *Engine) isTrustedLB(ipPrefix string) bool {
	if ipPrefix == "" {
		return false
	}
	for _, lb := range e.cfg.TrustedLBIPs {
		if strings.HasPrefix(lb, ipPrefix) {
			return true
		}
	}
	return false
}

func (e *Engine) isForgedIP(ipStr string) bool {
	if e.forgedSet[ipStr] {
		return true
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate()
}

// ProcessHTTPJSONLine evaluates a structured JSON HTTP/API request log line.
func (e *Engine) ProcessHTTPJSONLine(line string) {
	e.linesScanned.Add(1)
	e.evalCustomRegexes("http_json", line)
	now := time.Now()
	if strings.Contains(line, `"event":"ip_binding_rejected"`) {
		e.processIPBindRejected(line, now)
		return
	}
	if strings.Contains(line, `"event":"api_request"`) || strings.Contains(line, `"client_ip"`) {
		e.processHTTPAPIRequest(line, now)
		return
	}
	if strings.Contains(line, "|||") {
		if m := reAuditDelim.FindStringSubmatch(line); len(m) == 6 {
			cid, kname, pth, ua, ip := m[1], m[2], m[3], m[4], m[5]
			e.checkCommonIndicators("http_audit", ip, cid, kname, pth, ua, now)
		}
	}
}

func (e *Engine) processHTTPAPIRequest(line string, now time.Time) {
	payload := extractJSONPart(line)
	if payload == "" {
		return
	}
	var obj struct {
		ClientIP  string `json:"client_ip"`
		UserAgent string `json:"user_agent"`
		Path      string `json:"path"`
		Method    string `json:"method"`
		Headers   string `json:"headers"`
		Body      string `json:"body"`
	}
	if err := json.Unmarshal([]byte(payload), &obj); err != nil {
		return
	}

	cip := strings.TrimSpace(obj.ClientIP)
	e.trackSlash24(cip, now)

	// SPOOF-01: X-Forwarded-For 2nd-IP mismatch against trusted load balancer IPs
	if len(e.cfg.TrustedLBIPs) > 0 {
		if xff, ok := extractHeaderVal(obj.Headers, "X-Forwarded-For"); ok {
			parts := strings.Split(xff, ",")
			if len(parts) >= 2 {
				second := strings.TrimSpace(parts[1])
				if second != "" && !e.isTrustedLB(second) {
					e.disp.Emit(alert.Event{
						RuleID:   "SPOOF-01",
						Severity: "P0",
						Title:    "X-Forwarded-For IP Spoofing Detected",
						Details:  fmt.Sprintf("claimed=%s real_2nd_ip=%s path=%s ua=%s xff=%s", strings.TrimSpace(parts[0]), second, obj.Path, obj.UserAgent, trunc(xff, 90)),
						DedupKey: second + "|" + obj.Path,
					})
				}
			}
		}
	}

	// SPOOF-02: Forged or impossible client IP
	if e.isForgedIP(cip) && !e.isAllowlisted(cip) {
		e.disp.Emit(alert.Event{
			RuleID:   "SPOOF-02",
			Severity: "P0",
			Title:    "Forged / Impossible Client IP",
			Details:  fmt.Sprintf("client_ip=%s path=%s method=%s ua=%s", cip, obj.Path, obj.Method, obj.UserAgent),
			DedupKey: cip,
		})
	}

	// SPOOF-03: Direct origin hit bypassing expected load balancer Via header
	expectedVia := e.cfg.ExpectedViaHeader
	if expectedVia == "" {
		expectedVia = "1.1 google"
	}
	if e.cfg.CheckLBVia && obj.Headers != "" && !strings.Contains(obj.Headers, expectedVia) && !e.isAllowlisted(cip) {
		e.disp.Emit(alert.Event{
			RuleID:   "SPOOF-03",
			Severity: "P0",
			Title:    "Direct Origin Hit Bypassing Load Balancer",
			Details:  fmt.Sprintf("client_ip=%s path=%s missing expected Via header %q", cip, obj.Path, expectedVia),
			DedupKey: cip,
		})
	}

	// SQLI-01 / SQLI-05
	if reSQLi.MatchString(obj.Body) || reSQLi.MatchString(obj.Path) {
		rule := "SQLI-01"
		low := strings.ToLower(obj.Body + obj.Path)
		if strings.Contains(low, "sleep(") || strings.Contains(low, "waitfor delay") || strings.Contains(low, "dbms_pipe") {
			rule = "SQLI-05"
		}
		e.disp.Emit(alert.Event{
			RuleID:   rule,
			Severity: "P0",
			Title:    "SQL Injection Payload Detected",
			Details:  fmt.Sprintf("ip=%s %s %s body=%s", cip, obj.Method, obj.Path, trunc(obj.Body, 180)),
			DedupKey: cip + "|" + obj.Path,
		})
	}

	// SQLI-04
	if reBadUA.MatchString(obj.UserAgent) {
		e.disp.Emit(alert.Event{
			RuleID:   "SQLI-04",
			Severity: "P1",
			Title:    "Security Scanner User-Agent Detected",
			Details:  fmt.Sprintf("ip=%s ua=%s path=%s", cip, obj.UserAgent, obj.Path),
			DedupKey: cip + "|" + obj.UserAgent,
		})
	}

	// PERSIST-06: On-Behalf-Of sub-account impersonation header
	if strings.Contains(obj.Headers, "On-Behalf-Of") && !e.isAllowlisted(cip) {
		obo, _ := extractHeaderVal(obj.Headers, "On-Behalf-Of")
		e.disp.Emit(alert.Event{
			RuleID:   "PERSIST-06",
			Severity: "P1",
			Title:    "On-Behalf-Of Sub-Account Header Used",
			Details:  fmt.Sprintf("ip=%s on_behalf_of=%s path=%s ua=%s", cip, obo, obj.Path, obj.UserAgent),
			DedupKey: cip + "|" + obo,
		})
	}

	// PERSIST-07: Configured campaign / probe patterns
	if e.matchesCampaign(obj.Body) || e.matchesCampaign(obj.Path) {
		e.disp.Emit(alert.Event{
			RuleID:   "PERSIST-07",
			Severity: "P0",
			Title:    "Configured Campaign / Probe Pattern Detected",
			Details:  fmt.Sprintf("ip=%s %s %s body=%s", cip, obj.Method, obj.Path, trunc(obj.Body, 180)),
			DedupKey: cip,
		})
	}

	// PERSIST-02 / PERSIST-03: Domain registration checks
	if strings.Contains(obj.Path, "/domains") && obj.Method == "POST" {
		if e.isSensitiveDomain(obj.Body) {
			e.disp.Emit(alert.Event{
				RuleID:   "PERSIST-02",
				Severity: "P0",
				Title:    "Sensitive / Protected Domain Added via API",
				Details:  fmt.Sprintf("ip=%s path=%s body=%s", cip, obj.Path, trunc(obj.Body, 160)),
				DedupKey: cip + "|" + obj.Body,
			})
		} else if reProbeDomain.MatchString(obj.Body) {
			e.disp.Emit(alert.Event{
				RuleID:   "PERSIST-03",
				Severity: "P0",
				Title:    "Synthetic Probe Domain Added via API",
				Details:  fmt.Sprintf("ip=%s path=%s body=%s", cip, obj.Path, trunc(obj.Body, 160)),
				DedupKey: cip + "|" + obj.Body,
			})
		}
	}

	// WEBHOOK-01: Suspicious webhook redirect (raw IP, ngrok, webhook.site, pipedream, oast)
	if strings.Contains(obj.Path, "/webhooks") && (obj.Method == "POST" || obj.Method == "PUT" || obj.Method == "PATCH") {
		if reWebhookURL.MatchString(obj.Body) && !e.isAllowlisted(cip) {
			e.disp.Emit(alert.Event{
				RuleID:   "WEBHOOK-01",
				Severity: "P0",
				Title:    "Suspicious Webhook Redirect / Relay Destination",
				Details:  fmt.Sprintf("ip=%s %s %s body=%s", cip, obj.Method, obj.Path, trunc(obj.Body, 180)),
				DedupKey: cip + "|" + obj.Path,
			})
		}
	}

	// EGRESS-07: Spoofed sensitive sender domain on mail send endpoint
	if strings.Contains(obj.Path, "/mail/send") && obj.Method == "POST" {
		if fm := reFromEmail.FindStringSubmatch(obj.Body); len(fm) == 2 {
			if e.isSensitiveDomain(fm[1]) && !e.isAllowlisted(cip) {
				e.disp.Emit(alert.Event{
					RuleID:   "EGRESS-07",
					Severity: "P0",
					Title:    "Spoofed Protected Sender Domain Attempt",
					Details:  fmt.Sprintf("ip=%s from=%s body=%s", cip, fm[1], trunc(obj.Body, 160)),
					DedupKey: cip + "|" + fm[1],
				})
			}
		}
	}

	// IOC-01
	if e.isAttackerIP(cip) {
		e.disp.Emit(alert.Event{
			RuleID:   "IOC-01",
			Severity: "P0",
			Title:    "Known Attacker IP Seen in API Logs",
			Details:  fmt.Sprintf("ip=%s %s %s ua=%s", cip, obj.Method, obj.Path, obj.UserAgent),
			DedupKey: cip,
		})
	}
}

func (e *Engine) processIPBindRejected(line string, now time.Time) {
	payload := extractJSONPart(line)
	if payload == "" {
		return
	}
	var obj struct {
		Username string `json:"username"`
		APIName  string `json:"api_name"`
		ClientIP string `json:"client_ip"`
		IP       string `json:"ip"`
	}
	if err := json.Unmarshal([]byte(payload), &obj); err != nil {
		return
	}
	ip := obj.ClientIP
	if ip == "" {
		ip = obj.IP
	}
	if e.isAllowlisted(ip) || e.qaAccounts[obj.Username] {
		return
	}

	if e.isTier0(obj.Username) || e.isLeakedKey(obj.APIName) {
		e.disp.Emit(alert.Event{
			RuleID:   "IPBIND-02",
			Severity: "P1",
			Title:    "IP-Binding Rejection on Tier-0 Account or Leaked Key",
			Details:  fmt.Sprintf("ip=%s user=%s key=%s", ip, obj.Username, obj.APIName),
			DedupKey: ip + "|" + obj.Username,
		})
	}

	cnt := e.trackWindowMap(e.ipBindAccts, ip, obj.Username, 24*time.Hour, now)
	if cnt >= e.cfg.Thresholds.IPBindAccountsPer24h {
		e.disp.Emit(alert.Event{
			RuleID:   "IPBIND-01",
			Severity: "P1",
			Title:    "Multi-Account IP-Binding Rejections from Unknown IP",
			Details:  fmt.Sprintf("ip=%s rejected across %d accounts in 24h (latest user=%s key=%s)", ip, cnt, obj.Username, obj.APIName),
			DedupKey: ip,
		})
	}
}

// ProcessAuditDelimLine evaluates a pipe-delimited (`|||`) audit log line.
// Format: <account_id>|||<api_key>|||<host>|||<path>|||<user_agent>|||<client_ip>
func (e *Engine) ProcessAuditDelimLine(line string) {
	e.linesScanned.Add(1)
	e.evalCustomRegexes("audit_delim", line)
	if !strings.Contains(line, "|||") {
		return
	}
	m := reAuditDelim.FindStringSubmatch(line)
	if len(m) != 6 {
		return
	}
	now := time.Now()
	cid, kname, pth, ua, ip := m[1], m[2], m[3], m[4], m[5]
	e.checkCommonIndicators("audit_delim", ip, cid, kname, pth, ua, now)

	// PERSIST-07: Configured campaign / probe patterns
	if e.matchesCampaign(pth) {
		e.disp.Emit(alert.Event{
			RuleID:   "PERSIST-07",
			Severity: "P0",
			Title:    "Configured Campaign / Probe Pattern in Audit Stream",
			Details:  fmt.Sprintf("ip=%s cid=%s key=%s path=%s", ip, cid, kname, trunc(pth, 160)),
			DedupKey: ip + "|" + cid,
		})
	}

	// EGRESS-08 + SQLI-01/SQLI-05 on /logs endpoints
	if strings.Contains(pth, "/logs") {
		e.processLogsEndpoint(cid, kname, pth, ip, now)
		return
	}

	// EGRESS-02: /mail/send multi-account spraying
	if strings.Contains(pth, "/mail/send") && !e.isAllowlisted(ip) {
		cnt := e.trackWindowMap(e.mailSendAccts, ip, cid, 1*time.Hour, now)
		if cnt >= e.cfg.Thresholds.MailSendAccountsPer1h {
			e.disp.Emit(alert.Event{
				RuleID:   "EGRESS-02",
				Severity: "P1",
				Title:    "Multi-Account Mail Send Spraying from Unfamiliar IP",
				Details:  fmt.Sprintf("ip=%s sent mail across %d distinct accounts in 1h (latest cid=%s key=%s)", ip, cnt, cid, kname),
				DedupKey: ip,
			})
		}
	}
}

func (e *Engine) processLogsEndpoint(cid, kname, pth, ip string, now time.Time) {
	qs := ""
	if idx := strings.IndexByte(pth, '?'); idx != -1 {
		qs = pth[idx+1:]
	}
	q, _ := url.ParseQuery(qs)

	// 1. SQLI-01 / SQLI-05 in log query parameters
	for _, param := range []string{"subject", "email", "rcptEmail", "search", "fromaddress", "query", "filter"} {
		val := q.Get(param)
		if val == "" {
			continue
		}
		if reSQLi.MatchString(val) {
			rule := "SQLI-01"
			low := strings.ToLower(val)
			if strings.Contains(low, "sleep(") || strings.Contains(low, "waitfor delay") || strings.Contains(low, "dbms_pipe") {
				rule = "SQLI-05"
			}
			e.disp.Emit(alert.Event{
				RuleID:   rule,
				Severity: "P0",
				Title:    "SQL Injection in Logs Query Parameter",
				Details:  fmt.Sprintf("ip=%s cid=%s key=%s %s=%s", ip, cid, kname, param, trunc(val, 140)),
				DedupKey: ip + "|" + param,
			})
		}
	}

	if e.isAllowlisted(ip) {
		return
	}

	// 2. EGRESS-08a: Large page size
	if limStr := q.Get("limit"); limStr != "" {
		if lim, err := strconv.Atoi(limStr); err == nil && lim >= e.cfg.Thresholds.LogsLimitAlert {
			e.disp.Emit(alert.Event{
				RuleID:   "EGRESS-08",
				Severity: "P0",
				Title:    "Mass Log Scraping (Large Page Limit)",
				Details:  fmt.Sprintf("ip=%s cid=%s key=%s limit=%d path=%s", ip, cid, kname, lim, trunc(pth, 140)),
				DedupKey: ip + "|limit",
			})
		}
	}

	// 3. EGRESS-08b: Incrementing pagination
	if off := strings.TrimSpace(q.Get("offset")); off != "" && off != "0" {
		cntIP := e.trackWindowMap(e.logOffsets, "ip:"+ip, off, 5*time.Minute, now)
		cntKey := e.trackWindowMap(e.logOffsets, "key:"+kname, off, 5*time.Minute, now)
		if cntIP >= e.cfg.Thresholds.LogsOffsetsPer5m || cntKey >= e.cfg.Thresholds.LogsOffsetsPer5m {
			e.disp.Emit(alert.Event{
				RuleID:   "EGRESS-08",
				Severity: "P0",
				Title:    "Mass Paginated Log Scraping Detected",
				Details:  fmt.Sprintf("ip=%s cid=%s key=%s hit %d/%d distinct non-zero offsets in 5m (latest offset=%s)", ip, cid, kname, cntIP, cntKey, off),
				DedupKey: ip + "|" + kname + "|offset",
			})
		}
	}

	// 4. EGRESS-08c: High velocity
	rateIP := e.trackRateSlice(e.logRate, "ip:"+ip, 1*time.Minute, now)
	rateKey := e.trackRateSlice(e.logRate, "key:"+kname, 1*time.Minute, now)
	maxRate := rateIP
	if rateKey > maxRate {
		maxRate = rateKey
	}
	if maxRate >= e.cfg.Thresholds.LogsCallsPerMin {
		sev := "P1"
		if maxRate >= 50 {
			sev = "P0"
		}
		e.disp.Emit(alert.Event{
			RuleID:   "EGRESS-08",
			Severity: sev,
			Title:    "High-Velocity Log Endpoint Scraping",
			Details:  fmt.Sprintf("ip=%s cid=%s key=%s made %d log calls in 60s (threshold %d)", ip, cid, kname, maxRate, e.cfg.Thresholds.LogsCallsPerMin),
			DedupKey: ip + "|rate",
		})
	}

	// 5. EGRESS-08d: Wide historical date sweep
	if sd, ed := q.Get("startdate"), q.Get("enddate"); sd != "" && ed != "" {
		t1, err1 := time.Parse("2006-01-02", sd[:minInt(10, len(sd))])
		t2, err2 := time.Parse("2006-01-02", ed[:minInt(10, len(ed))])
		if err1 == nil && err2 == nil {
			days := int(t2.Sub(t1).Hours() / 24)
			if days >= e.cfg.Thresholds.LogsDateSweepDays {
				e.disp.Emit(alert.Event{
					RuleID:   "EGRESS-08",
					Severity: "P1",
					Title:    "Wide Historical Log Date Sweep",
					Details:  fmt.Sprintf("ip=%s cid=%s key=%s queried %d-day span (%s to %s)", ip, cid, kname, days, sd, ed),
					DedupKey: ip + "|datesweep",
				})
			}
		}
	}
}

// ProcessAuditCSVLine evaluates a standard 16-column audit CSV row.
func (e *Engine) ProcessAuditCSVLine(line string) {
	e.linesScanned.Add(1)
	e.evalCustomRegexes("audit_csv", line)
	if strings.HasPrefix(line, "client_id,") {
		return
	}
	rec, err := csv.NewReader(strings.NewReader(line)).Read()
	if err != nil || len(rec) < 16 {
		return
	}
	now := time.Now()
	cid, user, kname := rec[0], rec[1], rec[2]
	mod, _, action, desc := rec[4], rec[5], rec[6], rec[7]
	newVal, ip, status := rec[12], rec[13], rec[15]

	e.checkCommonIndicators("audit_csv", ip, cid, kname, mod+"/"+action, "", now)

	if mod == "APIKey" && action == "UPDATE" {
		if reNumericHex.MatchString(strings.TrimSpace(kname)) || reNumericHex.MatchString(strings.TrimSpace(newVal)) {
			e.disp.Emit(alert.Event{
				RuleID:   "SQLI-02",
				Severity: "P0",
				Title:    "Encoded Data Exfiltration via APIKey Update",
				Details:  fmt.Sprintf("cid=%s user=%s ip=%s key=%s", cid, user, ip, trunc(kname, 60)),
				DedupKey: cid + "|" + ip,
			})
		}
		if reSQLi.MatchString(desc) || reSQLi.MatchString(newVal) || reSQLi.MatchString(kname) {
			e.disp.Emit(alert.Event{
				RuleID:   "SQLI-01",
				Severity: "P0",
				Title:    "SQL Injection in Audit Log (APIKey UPDATE)",
				Details:  fmt.Sprintf("cid=%s user=%s ip=%s desc=%s", cid, user, ip, trunc(desc, 140)),
				DedupKey: cid + "|" + ip,
			})
		}
		cnt := e.trackRateSlice(e.keyUpdTimes, cid, 1*time.Minute, now)
		if cnt >= e.cfg.Thresholds.APIKeyUpdatePerMin {
			e.disp.Emit(alert.Event{
				RuleID:   "SQLI-03",
				Severity: "P0",
				Title:    "High-Velocity APIKey UPDATE Burst",
				Details:  fmt.Sprintf("cid=%s user=%s ip=%s hit %d updates in 60s", cid, user, ip, cnt),
				DedupKey: cid,
			})
		}
	}

	if mod == "Integrations" && action == "VIEW" && status == "SUCCESS" && !e.isAllowlisted(ip) {
		cnt := e.trackWindowMap(e.smtpAccts, ip, cid, 1*time.Hour, now)
		if cnt >= e.cfg.Thresholds.SMTPViewsAccountsPer1h {
			e.disp.Emit(alert.Event{
				RuleID:   "PANEL-01",
				Severity: "P0",
				Title:    "Multi-Account Credential View Pattern",
				Details:  fmt.Sprintf("ip=%s viewed integration credentials across %d accounts in 1h (latest cid=%s user=%s)", ip, cnt, cid, user),
				DedupKey: ip,
			})
		}
	}

	if strings.Contains(strings.ToLower(mod+desc), "2fa") && (action == "UPDATE" || action == "CREATE") && !e.isAllowlisted(ip) {
		cnt := e.trackWindowMap(e.twoFAAccts, ip, cid, 1*time.Hour, now)
		if cnt >= e.cfg.Thresholds.TwoFAAccountsPer1h {
			e.disp.Emit(alert.Event{
				RuleID:   "PANEL-02",
				Severity: "P0",
				Title:    "Multi-Account 2FA Takeover Pattern",
				Details:  fmt.Sprintf("ip=%s modified 2FA across %d accounts in 1h (latest cid=%s user=%s)", ip, cnt, cid, user),
				DedupKey: ip,
			})
		}
	}

	if mod == "APIKey" && action == "CREATE" && status == "SUCCESS" && kname != "" {
		cnt := e.trackWindowMap(e.keyNameAccts, kname, cid, 24*time.Hour, now)
		if cnt >= e.cfg.Thresholds.SameKeyNameAccountsPer24h {
			e.disp.Emit(alert.Event{
				RuleID:   "PERSIST-01",
				Severity: "P0",
				Title:    "Mass API Key Planting (Identical Key Name Across Accounts)",
				Details:  fmt.Sprintf("key_name=%s created across %d accounts in 24h (latest cid=%s ip=%s)", kname, cnt, cid, ip),
				DedupKey: kname,
			})
		}
	}

	if mod == "Webhook" && (action == "CREATE" || action == "UPDATE") && status == "SUCCESS" && !e.isAllowlisted(ip) {
		if reWebhookURL.MatchString(desc+" "+newVal) || e.isTier0(user) {
			e.disp.Emit(alert.Event{
				RuleID:   "WEBHOOK-01",
				Severity: "P0",
				Title:    "Suspicious / Tier-0 Webhook Added or Modified",
				Details:  fmt.Sprintf("cid=%s user=%s ip=%s desc=%s new=%s", cid, user, ip, trunc(desc, 100), trunc(newVal, 100)),
				DedupKey: cid + "|" + ip,
			})
		}
	}
}

// ProcessSMTPLine inspects Postfix / Exim / MTA SMTP auth & relay log lines (SMTP-01 & SMTP-02).
func (e *Engine) ProcessSMTPLine(line string) {
	e.linesScanned.Add(1)
	e.evalCustomRegexes("smtp", line)
	now := time.Now()
	low := strings.ToLower(line)

	ip := ""
	if m := reIPv4.FindStringSubmatch(line); len(m) == 2 {
		ip = m[1]
	}
	user := ""
	if m := reSMTPUser.FindStringSubmatch(line); len(m) == 2 {
		user = m[1]
	}
	if ip == "" || e.isAllowlisted(ip) {
		return
	}

	if strings.Contains(low, "authentication failed") || strings.Contains(low, "auth failed") || strings.Contains(low, "535 ") {
		cnt := e.trackRateSlice(e.smtpAuthFails, ip, 5*time.Minute, now)
		thr := e.cfg.Thresholds.SMTPAuthFailsPer5m
		if thr <= 0 {
			thr = 15
		}
		if cnt >= thr {
			e.disp.Emit(alert.Event{
				RuleID:   "SMTP-01",
				Severity: "P1",
				Title:    "SMTP Authentication Brute-Force / Spray Burst",
				Details:  fmt.Sprintf("ip=%s failed %d SMTP auths in 5m (latest user=%s)", ip, cnt, user),
				DedupKey: ip,
			})
		}
		return
	}

	if user != "" {
		if e.isAttackerIP(ip) || e.isTier0(user) {
			e.disp.Emit(alert.Event{
				RuleID:   "SMTP-02",
				Severity: "P0",
				Title:    "Unauthorised SMTP Relay Login (Attacker IP or Tier-0 Account)",
				Details:  fmt.Sprintf("ip=%s user=%s line=%s", ip, user, trunc(line, 160)),
				DedupKey: ip + "|" + user,
			})
		}
		cnt := e.trackWindowMap(e.smtpAuthUsers, ip, user, 1*time.Hour, now)
		thr := e.cfg.Thresholds.SMTPUsersPerIPPer1h
		if thr <= 0 {
			thr = 5
		}
		if cnt >= thr {
			e.disp.Emit(alert.Event{
				RuleID:   "SMTP-02",
				Severity: "P0",
				Title:    "Multi-Account SMTP Credential Abuse from Single IP",
				Details:  fmt.Sprintf("ip=%s authenticated as %d distinct SMTP accounts in 1h (latest=%s)", ip, cnt, user),
				DedupKey: ip + "|multi",
			})
		}
	}
}

// ProcessSSHAuthLine inspects Linux /var/log/secure or /var/log/auth.log (SSH-01 & SSH-02).
func (e *Engine) ProcessSSHAuthLine(line string) {
	e.linesScanned.Add(1)
	e.evalCustomRegexes("ssh_auth", line)
	now := time.Now()

	if m := reSSHFail.FindStringSubmatch(line); len(m) == 2 {
		ip := m[1]
		if e.isAllowlisted(ip) {
			return
		}
		cnt := e.trackRateSlice(e.sshAuthFails, ip, 5*time.Minute, now)
		thr := e.cfg.Thresholds.SSHAuthFailsPer5m
		if thr <= 0 {
			thr = 15
		}
		if cnt >= thr {
			e.disp.Emit(alert.Event{
				RuleID:   "SSH-01",
				Severity: "P1",
				Title:    "Linux SSH Brute-Force / Password Spray Detected",
				Details:  fmt.Sprintf("ip=%s generated %d failed SSH logins in 5m", ip, cnt),
				DedupKey: ip,
			})
		}
		return
	}

	if m := reSSHAccept.FindStringSubmatch(line); len(m) == 3 {
		user, ip := m[1], m[2]
		if e.isRogueUser(user) || e.isAttackerIP(ip) {
			e.disp.Emit(alert.Event{
				RuleID:   "SSH-02",
				Severity: "P0",
				Title:    "Rogue / Attacker SSH Login Accepted on Linux Host",
				Details:  fmt.Sprintf("user=%s ip=%s line=%s", user, ip, trunc(line, 160)),
				DedupKey: user + "|" + ip,
			})
		}
	}
}

func (e *Engine) checkCommonIndicators(src, ip, cid, kname, pth, ua string, now time.Time) {
	if e.isCanaryKey(kname) {
		e.disp.Emit(alert.Event{
			RuleID:     "CANARY-01",
			Severity:   "P0",
			Verdict:    "CONFIRMED_HOSTILE",
			Confidence: 100,
			Title:      "Honeypot Canary API Key Touched (" + src + ")",
			Details:    fmt.Sprintf("canary_key=%s cid=%s ip=%s path=%s ua=%s", kname, cid, ip, pth, ua),
			DedupKey:   kname + "|" + ip,
		})
	}
	if e.isForgedIP(ip) && !e.isAllowlisted(ip) {
		e.disp.Emit(alert.Event{
			RuleID:   "SPOOF-02",
			Severity: "P0",
			Title:    "Forged / Impossible IP in " + src,
			Details:  fmt.Sprintf("ip=%s cid=%s key=%s path=%s", ip, cid, kname, pth),
			DedupKey: ip,
		})
	}
	if e.isAttackerIP(ip) {
		e.disp.Emit(alert.Event{
			RuleID:   "IOC-01",
			Severity: "P0",
			Title:    "Known Attacker IP Activity (" + src + ")",
			Details:  fmt.Sprintf("ip=%s cid=%s key=%s path=%s", ip, cid, kname, pth),
			DedupKey: ip,
		})
	}
	if e.isPlantedKey(kname) {
		e.disp.Emit(alert.Event{
			RuleID:   "IOC-02",
			Severity: "P0",
			Title:    "Attacker-Planted API Key Used (" + src + ")",
			Details:  fmt.Sprintf("key=%s cid=%s ip=%s path=%s", kname, cid, ip, pth),
			DedupKey: kname + "|" + ip,
		})
	}
	if e.isLeakedKey(kname) && !e.isAllowlisted(ip) {
		e.disp.Emit(alert.Event{
			RuleID:   "IOC-03",
			Severity: "P0",
			Title:    "Leaked Internal Key Used from Non-Allowlisted IP",
			Details:  fmt.Sprintf("key=%s cid=%s ip=%s path=%s", kname, cid, ip, pth),
			DedupKey: kname + "|" + ip,
		})
	}
	if ua != "" && reBadUA.MatchString(ua) {
		e.disp.Emit(alert.Event{
			RuleID:   "SQLI-04",
			Severity: "P1",
			Title:    "Scanner User-Agent (" + src + ")",
			Details:  fmt.Sprintf("ip=%s ua=%s cid=%s path=%s", ip, ua, cid, pth),
			DedupKey: ip + "|" + ua,
		})
	}
	if !e.isAllowlisted(ip) && cid != "" {
		cnt := e.trackWindowMap(e.sprayAccts, ip, cid, 10*time.Minute, now)
		if cnt >= e.cfg.Thresholds.SprayAccountsPer10m {
			sev := "P1"
			if cnt >= 20 {
				sev = "P0"
			}
			e.disp.Emit(alert.Event{
				RuleID:   "SPRAY-01",
				Severity: sev,
				Title:    "Cross-Account API Key Spraying",
				Details:  fmt.Sprintf("ip=%s touched %d distinct accounts in 10m (latest cid=%s key=%s)", ip, cnt, cid, kname),
				DedupKey: ip,
			})
		}
	}
}

func (e *Engine) trackSlash24(ip string, now time.Time) {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return
	}
	prefix := parts[0] + "." + parts[1] + "." + parts[2]
	cnt := e.trackWindowMap(e.slash24Seen, prefix, ip, 1*time.Minute, now)
	if cnt >= e.cfg.Thresholds.Slash24BurstIPsPerMin {
		e.disp.Emit(alert.Event{
			RuleID:   "SPOOF-04",
			Severity: "P0",
			Title:    "Synthetic /24 IP Burst Detected",
			Details:  fmt.Sprintf("subnet=%s.0/24 generated %d distinct IPs in 60s", prefix, cnt),
			DedupKey: prefix,
		})
	}
}

func (e *Engine) trackWindowMap(store map[string]map[string]time.Time, outer, inner string, win time.Duration, now time.Time) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	m, ok := store[outer]
	if !ok {
		if len(store) >= e.maxMapSize {
			cutoff := now.Add(-win)
			pruneOuterMap(store, cutoff)
			if len(store) >= e.maxMapSize {
				evict := e.maxMapSize / 10
				if evict < 1 {
					evict = 1
				}
				for k := range store {
					delete(store, k)
					evict--
					if evict == 0 {
						break
					}
				}
			}
		}
		m = make(map[string]time.Time)
		store[outer] = m
	}
	if len(m) < 2000 {
		m[inner] = now
	}
	cutoff := now.Add(-win)
	for k, t := range m {
		if t.Before(cutoff) {
			delete(m, k)
		}
	}
	return len(m)
}

func (e *Engine) trackRateSlice(store map[string][]time.Time, key string, win time.Duration, now time.Time) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := store[key]; !ok && len(store) >= e.maxMapSize {
		pruneTimeSlices(store, now.Add(-win))
		if len(store) >= e.maxMapSize {
			evict := e.maxMapSize / 10
			if evict < 1 {
				evict = 1
			}
			for k := range store {
				delete(store, k)
				evict--
				if evict == 0 {
					break
				}
			}
		}
	}
	ts := append(store[key], now)
	cut := now.Add(-win)
	keep := ts[:0]
	for _, t := range ts {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	store[key] = keep
	return len(keep)
}

func extractJSONPart(line string) string {
	idx := strings.IndexByte(line, '{')
	if idx == -1 {
		return ""
	}
	return line[idx:]
}

func extractHeaderVal(headersJSON, key string) (string, bool) {
	needle := `"` + key + `":"`
	idx := strings.Index(headersJSON, needle)
	if idx == -1 {
		return "", false
	}
	start := idx + len(needle)
	rest := headersJSON[start:]
	end := len(rest)
	if i := strings.IndexByte(rest, '"'); i != -1 && i < end {
		end = i
	}
	if i := strings.Index(rest, "...[truncated]"); i != -1 && i < end {
		end = i
	}
	return rest[:end], true
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
