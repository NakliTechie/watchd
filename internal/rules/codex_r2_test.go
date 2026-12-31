package rules

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atrium-solutions/watchd/internal/alert"
	"github.com/atrium-solutions/watchd/internal/config"
)

func TestInitialLoadErrorExposedAndDegradedStatus(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bad.json"), []byte(`{"version":"bad","regex_rules":[{"id":"R1","pattern":"[invalid"}]}`), 0640); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.RulesDir = dir

	disp, _ := alert.NewDispatcher(cfg.Alert, "test-host")
	defer disp.Close()
	eng := New(cfg, disp)

	if err := eng.InitialLoadError(); err == nil {
		t.Fatalf("expected InitialLoadError() to be non-nil for invalid rules dir")
	}
	degraded, errMsg := eng.LocalRulesStatus()
	if !degraded || errMsg == "" {
		t.Fatalf("expected LocalRulesStatus degraded=true with error, got degraded=%v err=%q", degraded, errMsg)
	}
}

func TestWindowSetOutOfOrderTimestampsAndExpiry(t *testing.T) {
	ws := newWindowSet()
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	// Insert newer event A at minute 10, then older event B at minute 1.
	ws.touch("A", t0.Add(10*time.Minute))
	ws.touch("B", t0.Add(1*time.Minute))
	// Out-of-order update for A with older timestamp must NOT regress A's timestamp.
	ws.touch("A", t0.Add(2*time.Minute))

	// Prune with 5m window at minute 12 (cutoff = minute 7): B must expire, A must remain!
	ws.prune(t0.Add(7 * time.Minute))
	if _, ok := ws.entries["B"]; ok {
		t.Fatalf("expected older late-arriving entry B to be pruned")
	}
	if _, ok := ws.entries["A"]; !ok {
		t.Fatalf("expected newer entry A to survive pruning and not be overwritten by older timestamp")
	}
}

func TestMultiTacticCorrelationPreservesEarlierObservations(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.Alert.CooldownSeconds = 0
	disp, _ := alert.NewDispatcher(cfg.Alert, "test-host")
	defer disp.Close()
	eng := New(cfg, disp)

	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	// Exact L1 M4 / L2 M03 scenario: {A}, {B}, {A, C} across 3 independent requests within 15m.
	eng.recordTacticsObservation("203.0.113.42", []string{"sqli"}, t0)
	eng.recordTacticsObservation("203.0.113.42", []string{"web_exploit"}, t0.Add(1*time.Minute))
	eng.recordTacticsObservation("203.0.113.42", []string{"sqli", "scanner_ua"}, t0.Add(2*time.Minute))

	if disp.TotalCount() != 1 {
		t.Fatalf("expected CORR-MULTI-TACTIC to fire for 3 independent observations {A},{B},{A,C}, got %d", disp.TotalCount())
	}
}

func TestEventTimeWatermarkPreventsPrematureWallClockSweep(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.Alert.CooldownSeconds = 0
	cfg.Thresholds.SSHAuthFailsPer5m = 5
	disp, _ := alert.NewDispatcher(cfg.Alert, "test-host")
	defer disp.Close()
	eng := New(cfg, disp)

	// Wall clock is 12:20, while delayed live log events are at 12:00..12:01 (20m behind wall clock).
	wallNow := time.Date(2026, 6, 1, 12, 20, 0, 0, time.UTC)
	eng.SetClock(func() time.Time { return wallNow })

	eventBase := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		ts := eventBase.Add(time.Duration(i) * 10 * time.Second).Format(time.RFC3339)
		eng.ProcessSSHAuthLine(fmt.Sprintf("%s host sshd[1]: Failed password for root from 198.51.100.55 port 2222 ssh2", ts))
	}

	// Periodic sweep runs at wallNow (20m ahead of event time); must use event-time watermark, NOT wallNow!
	eng.SweepPeriodic(wallNow)

	for i := 3; i < 5; i++ {
		ts := eventBase.Add(time.Duration(i) * 10 * time.Second).Format(time.RFC3339)
		eng.ProcessSSHAuthLine(fmt.Sprintf("%s host sshd[1]: Failed password for root from 198.51.100.55 port 2222 ssh2", ts))
	}
	if disp.TotalCount() == 0 {
		t.Fatalf("expected SSH-01 to fire across periodic sweep on delayed live stream")
	}

	// Verify audit_csv and audit_delim timestamp parsing.
	csvTS := eng.parseEventTime("audit_csv", "101,alice,key1,2026-06-01T12:05:00Z,APIKey,sub,UPDATE,desc,a,b,c,d,val,198.51.100.1,x,SUCCESS")
	if csvTS.Year() != 2026 || csvTS.Minute() != 5 {
		t.Fatalf("expected audit_csv timestamp parsed as 12:05, got %v", csvTS)
	}
	delimTS := eng.parseEventTime("audit_delim", "2026-06-01T12:06:00Z 101|||key1|||host|||/logs|||ua|||198.51.100.1")
	if delimTS.Year() != 2026 || delimTS.Minute() != 6 {
		t.Fatalf("expected audit_delim timestamp parsed as 12:06, got %v", delimTS)
	}
}

func TestRateWindowRejectedLateRecordDoesNotTriggerAlert(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.Alert.CooldownSeconds = 0
	cfg.Thresholds.SSHAuthFailsPer5m = 3
	disp, _ := alert.NewDispatcher(cfg.Alert, "test-host")
	defer disp.Close()
	eng := New(cfg, disp)

	tNow := time.Date(2026, 6, 1, 12, 10, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		ts := tNow.Add(time.Duration(i) * time.Second).Format(time.RFC3339)
		eng.ProcessSSHAuthLine(fmt.Sprintf("%s host sshd[1]: Failed password for root from 198.51.100.66 port 2222 ssh2", ts))
	}
	before := disp.TotalCount()

	// Send an out-of-window record from 20 minutes earlier: must be rejected and NOT re-trigger SSH-01!
	oldTS := tNow.Add(-20 * time.Minute).Format(time.RFC3339)
	eng.ProcessSSHAuthLine(fmt.Sprintf("%s host sshd[1]: Failed password for root from 198.51.100.66 port 2222 ssh2", oldTS))
	if disp.TotalCount() != before {
		t.Fatalf("expected rejected late record not to trigger another alert (before=%d, after=%d)", before, disp.TotalCount())
	}
	if eng.LateRecordRejections() != 1 {
		t.Fatalf("expected LateRecordRejections()==1, got %d", eng.LateRecordRejections())
	}
}

func TestLRUDetectorEvictionAndCounters(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.Thresholds.MaxWindowMapEntries = 3
	disp, _ := alert.NewDispatcher(cfg.Alert, "test-host")
	defer disp.Close()
	eng := New(cfg, disp)

	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		eng.trackWindowMap(eng.sprayAccts, fmt.Sprintf("198.51.100.%d", i), "acct1", 10*time.Minute, t0)
	}
	stats := eng.DetectorStats()["spray_accts"]
	if stats.Size != 3 || stats.Evictions != 2 {
		t.Fatalf("expected spray_accts size=3 evictions=2, got %+v", stats)
	}
}

func TestRemoteBundleErrorScrubsSignedURLTokens(t *testing.T) {
	secret := "SUPER_SECRET_GCS_SIG_987654321"
	signedURL := "http://127.0.0.1:1/rules.json?X-Goog-Signature=" + secret + "&token=abc"
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err := FetchAndCompileURL(ctx, signedURL, "")
	if err == nil {
		t.Fatalf("expected fetch error for unreachable port")
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "X-Goog-Signature") {
		t.Fatalf("signed URL query token leaked in error: %v", err)
	}
}

func TestHotReloaderDetectsUpdateBetweenNewAndStart(t *testing.T) {
	dir := t.TempDir()
	ruleA := `{"version":"v1","regex_rules":[{"id":"R-A","severity":"P1","title":"A","log_type":"syslog","pattern":"marker_a"}]}`
	ruleB := `{"version":"v2","regex_rules":[{"id":"R-B","severity":"P1","title":"B","log_type":"syslog","pattern":"marker_b"},{"id":"R-C","severity":"P1","title":"C","log_type":"syslog","pattern":"marker_c"}]}`
	p := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(p, []byte(ruleA), 0640); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.RulesDir = dir
	disp, _ := alert.NewDispatcher(cfg.Alert, "test-host")
	defer disp.Close()
	eng := New(cfg, disp)
	if eng.LoadedCustomRules() != 1 {
		t.Fatalf("expected 1 rule initially, got %d", eng.LoadedCustomRules())
	}

	// Mutate rules dir AFTER New() but BEFORE StartHotReloader().
	if err := os.WriteFile(p, []byte(ruleB), 0640); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		eng.StartHotReloader(ctx)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && eng.LoadedCustomRules() != 2 {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if eng.LoadedCustomRules() != 2 {
		t.Fatalf("expected StartHotReloader to reconcile update between New() and StartHotReloader(), got %d rules", eng.LoadedCustomRules())
	}
}

func TestWhitespaceNormalizationInRulesAndConfig(t *testing.T) {
	dir := t.TempDir()
	ruleJSON := `{"version":"ws","regex_rules":[{"id":" WS-1 ","severity":" P1 ","title":"WS","log_type":" syslog ","pattern":"ws_marker"}]}`
	if err := os.WriteFile(filepath.Join(dir, "ws.json"), []byte(ruleJSON), 0640); err != nil {
		t.Fatal(err)
	}
	cb, err := LoadAndCompileDir(dir)
	if err != nil {
		t.Fatalf("LoadAndCompileDir failed: %v", err)
	}
	if cb.RegexRules[0].Def.LogType != "syslog" || cb.RegexRules[0].Def.ID != "WS-1" {
		t.Fatalf("expected trimmed log_type and id, got %+v", cb.RegexRules[0].Def)
	}

	cfg := config.Default()
	cfg.LogInputs = []config.LogInput{{Path: "/var/log/syslog", Type: " syslog "}}
	cfg.Alert.Routes = map[string][]string{" P0 ": {" slack "}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	if cfg.LogInputs[0].Type != "syslog" {
		t.Fatalf("expected trimmed LogInputs[0].Type, got %q", cfg.LogInputs[0].Type)
	}
	if cfg.Alert.Routes["P0"][0] != "slack" {
		t.Fatalf("expected trimmed Routes[P0][0], got %q", cfg.Alert.Routes["P0"][0])
	}
}
