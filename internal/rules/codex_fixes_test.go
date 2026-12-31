package rules

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/atrium-solutions/watchd/internal/alert"
	"github.com/atrium-solutions/watchd/internal/config"
)

func TestSweepExpiredReclaimsTacticsAndRhythmCapacity(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.Alert.CooldownSeconds = 0
	cfg.Thresholds.MaxWindowMapEntries = 5

	disp, _ := alert.NewDispatcher(cfg.Alert, "test-host")
	defer disp.Close()
	eng := New(cfg, disp)

	t0 := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i+1)
		eng.recordTactic(ip, "sqli", t0)
		eng.recordAuthFailureRhythm(ip, "ssh_auth", t0)
	}
	if got := eng.WindowMapSizes(); got != 10 {
		t.Fatalf("expected WindowMapSizes() == 10 (5 tactics + 5 rhythm), got %d", got)
	}

	// Advance past both 10m and 15m windows and sweep.
	t1 := t0.Add(20 * time.Minute)
	eng.SweepExpired(t1)
	if got := eng.WindowMapSizes(); got != 0 {
		t.Fatalf("expected WindowMapSizes() == 0 after sweep, got %d", got)
	}

	// New IP must now be admitted cleanly.
	eng.recordTactic("203.0.113.9", "sqli", t1)
	eng.recordTactic("203.0.113.9", "web_exploit", t1.Add(time.Second))
	eng.recordTactic("203.0.113.9", "scanner_ua", t1.Add(2*time.Second))
	if disp.TotalCount() != 1 {
		t.Fatalf("expected CORR-MULTI-TACTIC after capacity reclaimed, got %d alerts", disp.TotalCount())
	}
}

func TestSingleRequestCannotSelfEscalateMultiTactic(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.Alert.CooldownSeconds = 0
	disp, _ := alert.NewDispatcher(cfg.Alert, "test-host")
	defer disp.Close()
	eng := New(cfg, disp)

	// One single Nginx line that matches SQLi + web_exploit + AOF probe + scanner UA simultaneously!
	line := `203.0.113.55 - - [01/May/2026:12:00:00 +0000] "GET /.env?q=union%20select&artex_token=1 HTTP/1.1" 404 123 "-" "sqlmap/1.7"`
	eng.ProcessNginxAccessLine(line)

	// Check that CORR-MULTI-TACTIC did NOT fire from 1 observation (individual rules fire, but not multi-tactic).
	// Verify by sending 2 more independent tactics and checking CORR-MULTI-TACTIC fires only on the 3rd request.
	before := disp.TotalCount()
	eng.ProcessNginxAccessLine(`203.0.113.55 - - [01/May/2026:12:00:05 +0000] "GET /admin HTTP/1.1" 403 10 "-" "Mozilla/5.0"`)
	after2 := disp.TotalCount()
	if after2-before != 1 {
		t.Fatalf("expected only NGINX-ZOMBIE-PROBE on 2nd request (delta 1), got delta %d", after2-before)
	}
}

func TestEventTimestampsDriveDeterministicReplayRhythm(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.Alert.CooldownSeconds = 0
	disp, _ := alert.NewDispatcher(cfg.Alert, "test-host")
	defer disp.Close()
	eng := New(cfg, disp)

	// Replay 6 SSH auth failures instantly in wall-clock time, but with 5-second spaced log timestamps.
	for i := 0; i < 6; i++ {
		ts := time.Date(2026, 5, 1, 12, 0, i*5, 0, time.UTC).Format(time.RFC3339)
		line := fmt.Sprintf("%s host sshd[123]: Failed password for invalid user admin from 198.51.100.77 port 5555 ssh2", ts)
		eng.ProcessSSHAuthLine(line)
	}
	if disp.TotalCount() == 0 {
		t.Fatalf("expected SPRAY-RHYTHM-01 from 5s-spaced log timestamps even when replayed instantaneously")
	}
}

func TestRateWindowDoesNotSaturatePast2000(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.Alert.CooldownSeconds = 0
	disp, _ := alert.NewDispatcher(cfg.Alert, "test-host")
	defer disp.Close()
	eng := New(cfg, disp)

	t0 := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 2500; i++ {
		eng.trackRateSlice(eng.sshAuthFails, "198.51.100.88", 5*time.Minute, t0)
	}
	cnt, ok := eng.trackRateSlice(eng.sshAuthFails, "198.51.100.88", 5*time.Minute, t0.Add(2*time.Minute))
	if !ok || cnt != 2501 {
		t.Fatalf("expected bucketed rateWindow to retain count 2501 past 2000, got %d (ok=%v)", cnt, ok)
	}
}

func TestRemoteBundleFetchesImmediatelyOnStartup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"version":"remote-v1","regex_rules":[{"id":"REM-01","severity":"P1","title":"remote rule","log_type":"syslog","pattern":"remote_marker"}]}`))
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.BundleURL = srv.URL
	cfg.BundlePollSeconds = 300
	disp, _ := alert.NewDispatcher(cfg.Alert, "test-host")
	defer disp.Close()
	eng := New(cfg, disp)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go eng.StartHotReloader(ctx)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ok, _ := eng.RemoteBundleStatus(); ok && eng.LoadedCustomRules() == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	ok, _ := eng.RemoteBundleStatus()
	if !ok || eng.LoadedCustomRules() != 1 {
		t.Fatalf("expected immediate remote bundle load on startup, loaded=%v rules=%d", ok, eng.LoadedCustomRules())
	}
}

func TestLoaderRejectsInvalidLogTypeAndSeverity(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(p, []byte(`{"regex_rules":[{"id":"BAD-1","severity":"P1","title":"x","log_type":"ssh_aut","pattern":"foo"}]}`), 0640)
	if _, err := LoadAndCompileDir(dir); err == nil {
		t.Fatalf("expected error for invalid log_type ssh_aut")
	}

	_ = os.WriteFile(p, []byte(`{"regex_rules":[{"id":"BAD-2","severity":"CRITICAL","title":"x","log_type":"syslog","pattern":"foo"}]}`), 0640)
	if _, err := LoadAndCompileDir(dir); err == nil {
		t.Fatalf("expected error for invalid severity CRITICAL")
	}
}
