package rules

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/atrium-solutions/watchd/internal/alert"
	"github.com/atrium-solutions/watchd/internal/config"
)

// Codex Scenario #1: Concurrent outer-map eviction storm + single-IP inner-key flood + SweepExpired.
func TestCodexStressWindowMapEvictionAndInnerCap(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.Thresholds.MaxWindowMapEntries = 1000

	disp, err := alert.NewDispatcher(cfg.Alert, "stress-host")
	if err != nil {
		t.Fatal(err)
	}
	defer disp.Close()
	eng := New(cfg, disp)

	now := time.Now().UTC()
	var wg sync.WaitGroup
	// 4 goroutines flooding 40,000 distinct outer IPs + 4 goroutines flooding 5,000 inner accounts on one IP
	for g := 0; g < 4; g++ {
		wg.Add(2)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 10000; i++ {
				eng.trackWindowMap(eng.sprayAccts, fmt.Sprintf("198.51.%d.%d", id*50+i/200, i%200), "acct-1", 10*time.Minute, now)
			}
		}(g)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 2500; i++ {
				eng.trackWindowMap(eng.sprayAccts, "203.0.113.1", fmt.Sprintf("acct-%d-%d", id, i), 10*time.Minute, now)
			}
		}(g)
	}
	wg.Wait()

	eng.mu.Lock()
	outerLen := eng.sprayAccts.len()
	innerLen := 0
	if ws, ok := eng.sprayAccts.get("203.0.113.1"); ok && ws != nil {
		innerLen = len(ws.entries)
	}
	eng.mu.Unlock()

	if outerLen > cfg.Thresholds.MaxWindowMapEntries {
		t.Fatalf("outer sprayAccts exceeded MaxWindowMapEntries: %d > %d", outerLen, cfg.Thresholds.MaxWindowMapEntries)
	}
	if innerLen > 2000 {
		t.Fatalf("inner windowSet exceeded 2000 cap: %d > 2000", innerLen)
	}
}

// Codex Scenario #5: Concurrent valid/invalid ReloadRulesDir + 8 log-processing goroutines under -race.
func TestCodexStressConcurrentRuleReloadAndEvaluation(t *testing.T) {
	dir := t.TempDir()
	validA := `{"version":"a","regex_rules":[{"id":"R-A","log_type":"nginx_access","severity":"P1","title":"A","pattern":"/needle-a"}]}`
	validB := `{"version":"b","regex_rules":[{"id":"R-B","log_type":"nginx_access","severity":"P1","title":"B","pattern":"/needle-b"}]}`
	invalid := `{"version":"bad","regex_rules":[{"id":"R-BAD","log_type":"nginx_access","severity":"P1","title":"Bad","pattern":"[unclosed"}]}`

	bundlePath := filepath.Join(dir, "bundle.json")
	if err := os.WriteFile(bundlePath, []byte(validA), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.RulesDir = dir
	disp, err := alert.NewDispatcher(cfg.Alert, "stress-host")
	if err != nil {
		t.Fatal(err)
	}
	defer disp.Close()
	eng := New(cfg, disp)

	var wg sync.WaitGroup
	stop := make(chan struct{})
	// 8 concurrent log evaluators
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					eng.ProcessNginxAccessLine(`198.51.100.2 - - [30/Dec/2026:10:00:01 +0000] "GET /needle-a HTTP/1.1" 200 12 "-" "Mozilla/5.0"`)
				}
			}
		}()
	}

	// Alternate validA, invalid, validB 30 times
	for i := 0; i < 30; i++ {
		switch i % 3 {
		case 0:
			_ = os.WriteFile(bundlePath, []byte(validA), 0o644)
			if err := eng.ReloadRulesDir(dir); err != nil {
				t.Fatalf("validA reload failed: %v", err)
			}
		case 1:
			_ = os.WriteFile(bundlePath, []byte(invalid), 0o644)
			if err := eng.ReloadRulesDir(dir); err == nil {
				t.Fatalf("expected invalid regex bundle to be rejected")
			}
			// Last valid bundle must remain active
			if eng.LoadedCustomRules() != 1 {
				t.Fatalf("expected last-known-good rule to survive invalid reload, got %d", eng.LoadedCustomRules())
			}
		case 2:
			_ = os.WriteFile(bundlePath, []byte(validB), 0o644)
			if err := eng.ReloadRulesDir(dir); err != nil {
				t.Fatalf("validB reload failed: %v", err)
			}
		}
	}
	close(stop)
	wg.Wait()
}
