package rules

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atrium-solutions/watchd/internal/alert"
	"github.com/atrium-solutions/watchd/internal/config"
	"github.com/atrium-solutions/watchd/internal/dbmon"
	"github.com/atrium-solutions/watchd/internal/hostmon"
)

type mockSink struct {
	name   string
	mu     sync.Mutex
	events []alert.Event
}

func (m *mockSink) Name() string { return m.name }
func (m *mockSink) Send(_ context.Context, ev alert.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, ev)
	return nil
}
func (m *mockSink) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.events)
}

func newTestEngine(t *testing.T) (*Engine, *alert.Dispatcher) {
	t.Helper()
	cfg := config.Default()
	cfg.Alert.CooldownSeconds = 0
	cfg.Alert.MinSeverity = "P2"
	cfg.Alert.Silent = true
	cfg.TrustedLBIPs = []string{"203.0.113.10"}
	cfg.IOCs.AttackerIPs = []string{"198.51.100.42"}
	cfg.IOCs.PlantedKeys = []string{"planted_key_01"}
	cfg.IOCs.LeakedKeys = []string{"leaked_internal_key_01"}
	cfg.IOCs.SensitiveDomains = []string{"examplebank.com", "corp-internal.example"}
	cfg.IOCs.CampaignPatterns = []string{`(?i)(SEC-AUDIT|disposable-relay\.example)`}
	cfg.IOCs.RogueUsers = []string{"rogueadmin"}
	cfg.Allowlist.IPs = []string{"192.0.2.10", "192.0.2.11"}
	disp, err := alert.NewDispatcher(cfg.Alert, "test-linux-node")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(disp.Close)
	return New(cfg, disp), disp
}

func TestSpoof01CatchesMismatchAndIgnoresNormalLB(t *testing.T) {
	eng, disp := newTestEngine(t)

	normal := `2026-12-27T13:56:43Z	api-gateway	{"event":"api_request","client_ip":"192.0.2.50","user_agent":"curl/8.7","path":"/v1/messages","method":"GET","headers":"{\"X-Forwarded-For\":\"192.0.2.50, 203.0.113.10, 203.0.113.10\"}","body":""}`
	eng.ProcessHTTPJSONLine(normal)
	if disp.TotalCount() != 0 {
		t.Fatalf("expected 0 alerts for normal LB header, got %d", disp.TotalCount())
	}

	spoofed := `2026-12-27T13:55:57Z	api-gateway	{"event":"api_request","client_ip":"192.0.2.80","user_agent":"custom-client","path":"/v1/messages","method":"GET","headers":"{\"X-Forwarded-For\":\"192.0.2.80, 198.51.100.99, 203.0.113.10\"}","body":""}`
	eng.ProcessHTTPJSONLine(spoofed)
	if disp.TotalCount() == 0 {
		t.Fatalf("expected SPOOF-01 alert on spoofed X-Forwarded-For")
	}
}

func TestSQLiSensitiveDomainOBOAndCampaignIOCs(t *testing.T) {
	eng, disp := newTestEngine(t)

	sqli := `2026-12-23T21:01:00Z	api-gateway	{"event":"api_request","client_ip":"198.51.100.42","user_agent":"curl/7.88.1","path":"/v1/api_keys","method":"POST","headers":"{}","body":"{\"name\":\"cv'; SELECT pg_sleep(4)--\"}"}`
	eng.ProcessHTTPJSONLine(sqli)
	if disp.TotalCount() < 2 {
		t.Fatalf("expected SQLI-05 and IOC-01 alerts, got %d", disp.TotalCount())
	}

	before := disp.TotalCount()
	domainProbe := `2026-12-23T22:25:05Z	api-gateway	{"event":"api_request","client_ip":"198.51.100.77","user_agent":"python-requests/2.34.2","path":"/v1/mail/send","method":"POST","headers":"{\"On-Behalf-Of\":\"subacct1\"}","body":"{\"from\":{\"email\":\"security@examplebank.com\",\"name\":\"SEC-AUDIT\"},\"subject\":\"SEC-AUDIT-probe\"}"}`
	eng.ProcessHTTPJSONLine(domainProbe)
	if disp.TotalCount()-before < 3 {
		t.Fatalf("expected PERSIST-06, PERSIST-07, EGRESS-07 alerts, got %d", disp.TotalCount()-before)
	}

	before2 := disp.TotalCount()
	eng.ProcessAuditDelimLine(`2026-12-23T21:22:08Z	audit	{"Message":"99999|||mykey|||host|||/v1/logs?email=test@disposable-relay.example|||curl/7.88.1|||198.51.100.88"}`)
	if disp.TotalCount()-before2 < 1 {
		t.Fatalf("expected PERSIST-07 alert for configured campaign pattern, got %d", disp.TotalCount()-before2)
	}
}

func TestEgress08LogsScrapingAndSQLiParams(t *testing.T) {
	eng, disp := newTestEngine(t)

	// 1. Large limit >= 500
	before := disp.TotalCount()
	eng.ProcessAuditDelimLine(`2026-12-23T19:00:00Z	audit	30211|||somekey|||host|||/v2/logs?limit=500&offset=0|||Mozilla/5.0|||198.51.100.15`)
	if disp.TotalCount() <= before {
		t.Fatalf("expected EGRESS-08 alert for limit=500")
	}

	// 2. Incrementing pagination (>= 5 distinct non-zero offsets in 5m)
	before = disp.TotalCount()
	for _, off := range []int{50, 100, 150, 200, 250} {
		eng.ProcessAuditDelimLine(fmt.Sprintf(`2026-12-23T19:01:00Z	audit	12345|||clientkey|||host|||/v2/logs?limit=50&offset=%d|||Mozilla/5.0|||198.51.100.16`, off))
	}
	if disp.TotalCount() <= before {
		t.Fatalf("expected EGRESS-08 alert for 5 distinct non-zero offsets")
	}

	// 3. Wide historical date sweep (>= 30 days)
	before = disp.TotalCount()
	eng.ProcessAuditDelimLine(`2026-12-23T19:02:00Z	audit	12345|||clientkey|||host|||/v2/logs?startdate=2026-10-01&enddate=2026-12-23&limit=20|||Mozilla/5.0|||198.51.100.17`)
	if disp.TotalCount() <= before {
		t.Fatalf("expected EGRESS-08 alert for 83-day date sweep")
	}

	// 4. SQLi in /logs query parameter
	before = disp.TotalCount()
	eng.ProcessAuditDelimLine(`2026-12-23T19:03:00Z	audit	12345|||clientkey|||host|||/v2/logs?subject=x%27%20OR%20%271%27%3D%271&search=DBMS_PIPE.RECEIVE_MESSAGE(1,5)|||curl/7.88.1|||198.51.100.18`)
	if disp.TotalCount()-before < 2 {
		t.Fatalf("expected SQLI-01 and SQLI-05 alerts for /logs SQLi query params, got %d", disp.TotalCount()-before)
	}
}

func TestHotReloadRuleBundleAndBadRegexRejection(t *testing.T) {
	eng, disp := newTestEngine(t)
	dir := t.TempDir()

	good := `{"version":"v1","regex_rules":[{"id":"CUSTOM-01","severity":"P0","title":"Custom Hit","log_type":"http_json","pattern":"SUPER_SECRET_MARKER"}],"attacker_ips":["203.0.113.66"]}`
	if err := os.WriteFile(filepath.Join(dir, "01_good.json"), []byte(good), 0644); err != nil {
		t.Fatal(err)
	}
	if err := eng.ReloadRulesDir(dir); err != nil {
		t.Fatalf("expected valid reload, got %v", err)
	}
	if eng.LoadedCustomRules() != 1 {
		t.Fatalf("expected 1 custom rule, got %d", eng.LoadedCustomRules())
	}

	before := disp.TotalCount()
	eng.ProcessHTTPJSONLine(`2026-12-27T10:00:00Z	api-gateway	SUPER_SECRET_MARKER`)
	if disp.TotalCount() <= before {
		t.Fatalf("expected CUSTOM-01 alert after hot-reload")
	}

	bad := `{"version":"v2","regex_rules":[{"id":"BAD-01","severity":"P0","title":"Broken","log_type":"any","pattern":"[unclosed("}]}`
	_ = os.WriteFile(filepath.Join(dir, "02_bad.json"), []byte(bad), 0644)
	if err := eng.ReloadRulesDir(dir); err == nil {
		t.Fatalf("expected error for invalid regex bundle")
	}
	if eng.LoadedCustomRules() != 1 {
		t.Fatalf("expected previous valid bundle (1 rule) to remain active after failed reload")
	}
}

func TestHost04To07IntegrityAndPtraceMonitors(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.CooldownSeconds = 0
	cfg.Alert.Silent = true
	cfg.HostMonitor.RogueSSHPatterns = []string{`(?i)(rogue-key-tag|rogueuser)`}
	cfg.HostMonitor.RogueFilePatterns = []string{`(?i)(evil-shell|evil-keepalive)`}
	disp, _ := alert.NewDispatcher(cfg.Alert, "db-node-1")
	defer disp.Close()

	hm := hostmon.New(cfg.HostMonitor, nil, disp)
	tmp := t.TempDir()

	// HOST-04: MySQL UDF plugin drop
	plugDir := filepath.Join(tmp, "mysql_plugin")
	_ = os.MkdirAll(plugDir, 0755)
	_ = os.WriteFile(filepath.Join(plugDir, "legit.so"), []byte("ok"), 0644)
	hm.ScanMySQLPlugins([]string{plugDir})
	before := disp.TotalCount()
	_ = os.WriteFile(filepath.Join(plugDir, "udf_sys_exec.so"), []byte("evil-elf"), 0644)
	hm.ScanMySQLPlugins([]string{plugDir})
	if disp.TotalCount() <= before {
		t.Fatalf("expected HOST-04 alert on udf_sys_exec.so")
	}

	// HOST-05: Webshell & Cron persistence
	webDir := filepath.Join(tmp, "www")
	cronDir := filepath.Join(tmp, "cron.d")
	_ = os.MkdirAll(webDir, 0755)
	_ = os.MkdirAll(cronDir, 0755)
	before = disp.TotalCount()
	_ = os.WriteFile(filepath.Join(webDir, "evil-shell.php"), []byte("<?php system($_GET['c']); ?>"), 0644)
	_ = os.WriteFile(filepath.Join(cronDir, "evil-keepalive"), []byte("*/2 * * * * root /tmp/x"), 0644)
	hm.ScanWebAndCron([]string{webDir}, []string{cronDir})
	if disp.TotalCount()-before < 2 {
		t.Fatalf("expected 2 HOST-05 alerts for rogue webshell and cron file, got %d", disp.TotalCount()-before)
	}

	// HOST-06: Rogue SSH key & /etc/passwd user
	sshFile := filepath.Join(tmp, "authorized_keys")
	passwdFile := filepath.Join(tmp, "passwd")
	_ = os.WriteFile(sshFile, []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAEXAMPLE rogue-key-tag\n"), 0644)
	_ = os.WriteFile(passwdFile, []byte("root:x:0:0:root:/root:/bin/bash\nrogueuser:x:1005:1005::/home/rogueuser:/bin/bash\n"), 0644)
	before = disp.TotalCount()
	hm.ScanSSHAndPasswd([]string{sshFile}, passwdFile)
	if disp.TotalCount()-before < 2 {
		t.Fatalf("expected 2 HOST-06 alerts for rogue SSH key & passwd entry, got %d", disp.TotalCount()-before)
	}

	// HOST-07: Simulated /proc/<pid>/mem scraping of mysqld
	procRoot := filepath.Join(tmp, "proc")
	_ = os.MkdirAll(filepath.Join(procRoot, "1000"), 0755)
	_ = os.WriteFile(filepath.Join(procRoot, "1000", "comm"), []byte("mysqld\n"), 0644)
	_ = os.MkdirAll(filepath.Join(procRoot, "2000", "fd"), 0755)
	_ = os.WriteFile(filepath.Join(procRoot, "2000", "comm"), []byte("python3\n"), 0644)
	_ = os.WriteFile(filepath.Join(procRoot, "2000", "cmdline"), []byte("python3\x00/tmp/memdump.py\x00/proc/1000/mem\x00"), 0644)
	_ = os.Symlink("/proc/1000/mem", filepath.Join(procRoot, "2000", "fd", "3"))
	before = disp.TotalCount()
	hm.ScanProcMemScraping(procRoot, []string{"mysqld", "postgres", "vault"})
	if disp.TotalCount() <= before {
		t.Fatalf("expected HOST-07 alert on /proc/1000/mem scraping")
	}
}

func TestDBMonitorAndHostEgressMonitor(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.CooldownSeconds = 0
	cfg.Alert.Silent = true
	cfg.DBMonitor.Enabled = true
	cfg.HostMonitor.Enabled = true
	cfg.HostMonitor.StrictNoExternalTCP = true
	disp, _ := alert.NewDispatcher(cfg.Alert, "db-node-1")
	defer disp.Close()

	dbm := dbmon.New(cfg.DBMonitor, disp)
	dbm.ProcessSlowLogLine("# Query_time: 4.2  Lock_time: 0.00  Rows_sent: 50000  Rows_examined: 250000")
	dbm.ProcessSlowLogLine("SELECT table_name FROM information_schema.tables;")
	if disp.TotalCount() < 2 {
		t.Fatalf("expected DB-01 alerts, got %d", disp.TotalCount())
	}

	hm := hostmon.New(cfg.HostMonitor, nil, disp)
	base := time.Now()
	tx := uint64(0)
	for i := 0; i < 7; i++ {
		if i < 6 {
			tx += 2 * 1024 * 1024
		} else {
			tx += 60 * 1024 * 1024
		}
		line := "Inter-|   Receive |  Transmit\n  eth0: 100 1 0 0 0 0 0 0 " + fmt.Sprintf("%d", tx) + " 1 0 0 0 0 0 0\n"
		hm.EvaluateNetDev(line, base.Add(time.Duration(i*30)*time.Second))
	}
	beforeTCP := disp.TotalCount()
	tcpSample := "  sl  local_address rem_address   st\n   0: 0100000A:C350 096433C6:01BB 01\n"
	hm.EvaluateProcNetTCP(tcpSample, base)
	if disp.TotalCount() <= beforeTCP {
		t.Fatalf("expected HOST-02 alert for external TCP socket")
	}
}

func TestMultiChannelSeverityRouting(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.CooldownSeconds = 0
	cfg.Alert.Silent = true
	cfg.Alert.MinSeverity = "P2"
	cfg.Alert.Routes = map[string][]string{
		"P0": {"slack", "sms"},
		"P1": {"slack"},
	}
	disp, _ := alert.NewDispatcher(cfg.Alert, "route-test")
	sSlack := &mockSink{name: "slack"}
	sSMS := &mockSink{name: "sms"}
	disp.RegisterSink(sSlack)
	disp.RegisterSink(sSMS)

	disp.Emit(alert.Event{RuleID: "R1", Severity: "P1", Title: "P1 Event", DedupKey: "1"})
	disp.Emit(alert.Event{RuleID: "R0", Severity: "P0", Title: "P0 Event", DedupKey: "2"})
	disp.Close()

	if sSlack.count() != 2 || sSMS.count() != 1 {
		t.Fatalf("expected slack=2 sms=1, got slack=%d sms=%d", sSlack.count(), sSMS.count())
	}
}

func TestStress50KIPsMemoryCap(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.Alert.CooldownSeconds = 600
	cfg.Thresholds.MaxWindowMapEntries = 5000
	disp, _ := alert.NewDispatcher(cfg.Alert, "stress-node")
	defer disp.Close()

	eng := New(cfg, disp)
	for i := 0; i < 50000; i++ {
		ip := fmt.Sprintf("198.%d.%d.%d", (i>>16)&0xFF, (i>>8)&0xFF, i&0xFF)
		line := fmt.Sprintf(`2026-12-23T20:00:00Z	audit	%d|||key1|||host|||/v1/mail/send|||Mozilla/5.0|||%s`, i%1000, ip)
		eng.ProcessAuditDelimLine(line)
	}

	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	allocMB := float64(ms.Alloc) / (1024 * 1024)
	t.Logf("50,000-IP stress test: Alloc=%.2f MB, WindowMapEntries=%d", allocMB, eng.WindowMapSizes())

	if allocMB >= 50.0 {
		t.Fatalf("memory cap exceeded: Alloc=%.2f MB (must be < 50 MB)", allocMB)
	}
	if eng.WindowMapSizes() > cfg.Thresholds.MaxWindowMapEntries*3 {
		t.Fatalf("window maps grew unbounded: %d entries", eng.WindowMapSizes())
	}
}

func TestCanaryWebhookSMTPSSHAndCloudMetadata(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.CooldownSeconds = 0
	cfg.Alert.Silent = true
	cfg.Alert.MinSeverity = "P2"
	cfg.IOCs.CanaryKeys = []string{"canary_honeypot_do_not_use"}
	cfg.IOCs.AttackerIPs = []string{"198.51.100.6"}
	cfg.IOCs.Tier0Accounts = []string{"tier0_acct_alpha"}
	cfg.IOCs.RogueUsers = []string{"roguepivot"}
	cfg.Thresholds.SMTPAuthFailsPer5m = 3
	cfg.Thresholds.SMTPUsersPerIPPer1h = 3
	cfg.Thresholds.SSHAuthFailsPer5m = 3

	disp, _ := alert.NewDispatcher(cfg.Alert, "v1-node")
	capSink := &mockSink{name: "capture"}
	disp.RegisterSink(capSink)

	eng := New(cfg, disp)

	// 1. CANARY-01 -> 100% CONFIRMED_HOSTILE
	eng.ProcessAuditDelimLine(`2026-12-28T10:00:00Z	audit	30211|||canary_honeypot_do_not_use|||host|||/v1/mail/send|||curl/8.0|||198.51.100.9`)

	// 2. WEBHOOK-01 -> webhook.site redirect
	eng.ProcessHTTPJSONLine(`2026-12-28T10:01:00Z	api-gateway	{"event":"api_request","client_ip":"198.51.100.57","user_agent":"curl/8.0","path":"/v1/webhooks","method":"POST","headers":"{}","body":"{\"name\":\"relay_hook\",\"url\":\"https://webhook.site/abc123\"}"}`)

	// 3. SMTP-01 (brute force) + SMTP-02 (Tier-0 login)
	for i := 0; i < 3; i++ {
		eng.ProcessSMTPLine(`Dec 28 10:02:00 mta1 postfix/smtpd[123]: warning: unknown[203.0.113.55]: SASL LOGIN authentication failed: 535 user=test`)
	}
	eng.ProcessSMTPLine(`Dec 28 10:02:05 mta1 postfix/smtpd[124]: client=unknown[203.0.113.77], sasl_method=LOGIN, sasl_username=tier0_acct_alpha`)

	// 4. SSH-01 (spray) + SSH-02 (rogue user / attacker IP login)
	for i := 0; i < 3; i++ {
		eng.ProcessSSHAuthLine(`Dec 28 10:03:00 db1 sshd[99]: Failed password for invalid user admin from 203.0.113.88 port 51234 ssh2`)
	}
	eng.ProcessSSHAuthLine(`Dec 28 10:03:10 db1 sshd[100]: Accepted publickey for roguepivot from 198.51.100.6 port 44321 ssh2`)

	// 5. HOST-08 (169.254.169.254 metadata token theft)
	procRoot := filepath.Join(t.TempDir(), "proc")
	_ = os.MkdirAll(filepath.Join(procRoot, "3333"), 0755)
	_ = os.WriteFile(filepath.Join(procRoot, "3333", "comm"), []byte("curl\n"), 0644)
	_ = os.WriteFile(filepath.Join(procRoot, "3333", "cmdline"), []byte("curl\x00-H\x00Metadata-Flavor: Google\x00http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token\x00"), 0644)
	hm := hostmon.New(cfg.HostMonitor, nil, disp)
	hm.ScanCloudMetadataTheft(procRoot)

	disp.Close()

	seen := map[string]alert.Event{}
	for _, ev := range capSink.events {
		seen[ev.RuleID] = ev
	}
	for _, req := range []string{"CANARY-01", "WEBHOOK-01", "SMTP-01", "SMTP-02", "SSH-01", "SSH-02", "HOST-08"} {
		ev, ok := seen[req]
		if !ok {
			t.Fatalf("missing expected alert %s (got %v)", req, seen)
		}
		if ev.Verdict == "" || ev.Confidence == 0 || ev.ActionHint == "" {
			t.Fatalf("alert %s missing verdict/confidence/action_hint: %+v", req, ev)
		}
	}
	if seen["CANARY-01"].Confidence != 100 || seen["CANARY-01"].Verdict != "CONFIRMED_HOSTILE" {
		t.Fatalf("expected CANARY-01 CONFIRMED_HOSTILE 100%%, got %+v", seen["CANARY-01"])
	}
	// P0-01: raw canary secret must never leak into alert Details
	if strings.Contains(seen["CANARY-01"].Details, "canary_honeypot_do_not_use") {
		t.Fatalf("canary key secret leaked into alert details: %s", seen["CANARY-01"].Details)
	}
}

func TestJSONObjectHeadersBundleMergeAndMissingRulesDir(t *testing.T) {
	eng, disp := newTestEngine(t)

	// P1-04: JSON object headers (not string-encoded) must be parsed cleanly
	objLine := `2026-12-29T10:00:00Z	api	{"event":"api_request","client_ip":"198.51.100.42","user_agent":"curl/8.0","path":"/v1/messages","method":"GET","headers":{"X-Forwarded-For":"198.51.100.42, 198.51.100.99, 203.0.113.10"},"body":{"note":"ok"}}`
	eng.ProcessHTTPJSONLine(objLine)
	if disp.TotalCount() < 2 {
		t.Fatalf("expected SPOOF-01 and IOC-01 for JSON object headers, got %d", disp.TotalCount())
	}

	// P1-02: Local + remote bundles merge instead of overwriting each other
	dir := t.TempDir()
	localJSON := `{"version":"local-1","regex_rules":[{"id":"LOCAL-01","severity":"P1","title":"Local","log_type":"any","pattern":"LOCAL_MARK"}]}`
	_ = os.WriteFile(filepath.Join(dir, "local.json"), []byte(localJSON), 0644)
	if err := eng.ReloadRulesDir(dir); err != nil {
		t.Fatal(err)
	}
	remote := EmptyBundle()
	remote.AttackerIPs["203.0.113.200"] = true
	eng.UpdateRemoteBundle(remote)
	if eng.LoadedCustomRules() != 1 || !eng.isAttackerIP("203.0.113.200") {
		t.Fatalf("expected merged local rule + remote attacker IP")
	}

	// P1-03: Missing explicitly configured rules_dir must return an error
	if _, err := LoadAndCompileDir(filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Fatalf("expected error for nonexistent rules_dir")
	}
}

func TestWindowSetParityExpiryRefreshAndCompaction(t *testing.T) {
	eng, _ := newTestEngine(t)
	base := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)

	// Insert 3 keys at t=0
	for i := 0; i < 3; i++ {
		eng.trackWindowMap(eng.sprayAccts, "ip1", fmt.Sprintf("k%d", i), 10*time.Minute, base)
	}
	// Refresh k0 at t=6m so it survives t=11m while k1 and k2 expire
	cnt := eng.trackWindowMap(eng.sprayAccts, "ip1", "k0", 10*time.Minute, base.Add(6*time.Minute))
	if cnt != 3 {
		t.Fatalf("expected 3 active keys at t=6m, got %d", cnt)
	}
	cnt = eng.trackWindowMap(eng.sprayAccts, "ip1", "k3", 10*time.Minute, base.Add(11*time.Minute))
	if cnt != 2 {
		t.Fatalf("expected 2 active keys (k0, k3) after k1/k2 expiry, got %d", cnt)
	}

	// Repeated refreshes of one key must compact queue and keep exact count=1
	for i := 0; i < 500; i++ {
		cnt = eng.trackWindowMap(eng.sprayAccts, "hot", "same", 10*time.Minute, base.Add(time.Duration(i)*time.Second))
		if cnt != 1 {
			t.Fatalf("expected count=1 on refresh %d, got %d", i, cnt)
		}
	}
	eng.mu.Lock()
	hotWS, _ := eng.sprayAccts.get("hot")
	nodeCount := len(hotWS.entries)
	eng.mu.Unlock()
	if nodeCount != 1 {
		t.Fatalf("expected 1 tracked node, got %d", nodeCount)
	}
}
