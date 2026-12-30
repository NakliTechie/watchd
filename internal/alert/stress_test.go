package alert

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/atrium-solutions/watchd/internal/config"
)

// Codex Scenario #4: Slowloris webhook + tiny queue + 32 concurrent producers + bounded Close().
func TestCodexStressSlowlorisWebhookAndBoundedShutdown(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Hold the connection open past shutdown to simulate slowloris/blackhole sink
		select {
		case <-r.Context().Done():
		case <-time.After(15 * time.Second):
		}
	}))
	defer srv.Close()

	cfg := config.Default().Alert
	cfg.Silent = true
	cfg.CooldownSeconds = 0
	cfg.QueueSize = 32
	cfg.Sinks.Slack.WebhookURL = srv.URL

	disp, err := NewDispatcher(cfg, "stress-host")
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				disp.Emit(Event{
					RuleID:   "STRESS-01",
					Severity: "P0",
					Title:    "Slowloris Stress Event",
					DedupKey: fmt.Sprintf("g%d-i%d", id, i),
				})
			}
		}(g)
	}
	wg.Wait()

	t0 := time.Now()
	disp.Close()
	elapsed := time.Since(t0)

	if disp.DroppedCount() == 0 {
		t.Fatalf("expected queue overflow DroppedCount > 0 under slowloris backpressure")
	}
	if elapsed > 4*time.Second {
		t.Fatalf("Close() took %v (> 4s bounded drain)", elapsed)
	}
}

// Codex Scenario #9: maxSeenEntries eviction storm + P2 -> P0 escalation always admitted.
func TestCodexStressDedupEvictionAndP0Escalation(t *testing.T) {
	cfg := config.Default().Alert
	cfg.Silent = true
	cfg.CooldownSeconds = 3600
	cfg.MinSeverity = "P2"

	disp, err := NewDispatcher(cfg, "stress-host")
	if err != nil {
		t.Fatal(err)
	}
	defer disp.Close()

	// Emit initial P2 on target key
	disp.Emit(Event{RuleID: "ESC-TEST", Severity: "P2", Title: "Initial P2", DedupKey: "hot-key"})
	// Flood 25,000 unique dedup keys to force multiple 10% eviction storms
	for i := 0; i < 25000; i++ {
		disp.Emit(Event{RuleID: "FLOOD", Severity: "P2", Title: "Flood", DedupKey: fmt.Sprintf("k-%d", i)})
	}
	beforeEsc := disp.TotalCount()
	// Escalate hot-key from P2 to P0 -> MUST NOT be suppressed by cooldown
	disp.Emit(Event{RuleID: "ESC-TEST", Severity: "P0", Title: "Escalated P0", DedupKey: "hot-key"})
	afterEsc := disp.TotalCount()

	disp.mu.Lock()
	seenLen := len(disp.seen)
	disp.mu.Unlock()

	if seenLen > maxSeenEntries {
		t.Fatalf("seen map exceeded maxSeenEntries: %d > %d", seenLen, maxSeenEntries)
	}
	if afterEsc != beforeEsc+1 {
		t.Fatalf("P2 -> P0 escalation was suppressed during eviction storm (before=%d after=%d)", beforeEsc, afterEsc)
	}
}
