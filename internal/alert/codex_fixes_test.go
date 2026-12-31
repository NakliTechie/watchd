package alert

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atrium-solutions/watchd/internal/config"
)

type funcSink struct {
	name string
	fn   func(ctx context.Context, ev Event) error
}

func (f funcSink) Name() string                           { return f.name }
func (f funcSink) Send(ctx context.Context, ev Event) error { return f.fn(ctx, ev) }

func TestSMTPHungServerHonorsContextAndDoesNotBlockSiblingSink(t *testing.T) {
	// Start a TCP server that accepts connections and never sends an SMTP greeting.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	for _, ch := range portStr {
		port = port*10 + int(ch-'0')
	}

	// Direct SMTP call must respect short context timeout.
	smtpSink := NewEmailSink(config.EmailSinkCfg{
		Mode:     "smtp",
		SMTPHost: host,
		SMTPPort: port,
		From:     "watchd@test",
		To:       []string{"ops@test"},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := smtpSink.Send(ctx, Event{RuleID: "TEST-ALERT", Severity: "P1", Title: "test"}); err == nil {
		t.Fatalf("expected timeout error from hung SMTP server")
	}
	if time.Since(start) > 1*time.Second {
		t.Fatalf("SMTP send did not abort promptly on context cancel: %v", time.Since(start))
	}

	// Dispatcher isolation: a hung sink must not block a healthy sibling sink or Close().
	cfg := config.Default().Alert
	cfg.Silent = true
	cfg.CooldownSeconds = 0
	cfg.MinSeverity = "P2"
	disp, err := NewDispatcher(cfg, "test-host")
	if err != nil {
		t.Fatal(err)
	}
	var healthyDelivered atomic.Int64
	disp.RegisterSink(funcSink{
		name: "hung",
		fn: func(ctx context.Context, ev Event) error {
			<-ctx.Done()
			return ctx.Err()
		},
	})
	disp.RegisterSink(funcSink{
		name: "healthy",
		fn: func(ctx context.Context, ev Event) error {
			healthyDelivered.Add(1)
			return nil
		},
	})

	disp.Emit(Event{RuleID: "SQLI-01", Severity: "P0", Title: "sqli", DedupKey: "k1"})
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) && healthyDelivered.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if healthyDelivered.Load() != 1 {
		t.Fatalf("healthy sink blocked by hung sibling; delivered=%d", healthyDelivered.Load())
	}

	closeStart := time.Now()
	disp.Close()
	if time.Since(closeStart) > 4*time.Second {
		t.Fatalf("Dispatcher.Close() took too long with hung sink: %v", time.Since(closeStart))
	}
}

func TestDedupDoesNotSuppressDroppedEventsAndP0Reserved(t *testing.T) {
	cfg := config.Default().Alert
	cfg.Silent = true
	cfg.CooldownSeconds = 300
	cfg.MinSeverity = "P2"
	cfg.QueueSize = 1

	disp, err := NewDispatcher(cfg, "test-host")
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	var p0Delivered atomic.Int64
	var targetDelivered atomic.Int64
	disp.RegisterSink(funcSink{
		name: "slow",
		fn: func(ctx context.Context, ev Event) error {
			<-release
			if ev.Severity == "P0" {
				p0Delivered.Add(1)
			}
			if ev.DedupKey == "retry-after-drop" {
				targetDelivered.Add(1)
			}
			return nil
		},
	})

	// Fill worker + queue (capacity 1) with P1 events.
	disp.Emit(Event{RuleID: "R1", Severity: "P1", Title: "fill1", DedupKey: "f1"})
	time.Sleep(20 * time.Millisecond)
	disp.Emit(Event{RuleID: "R1", Severity: "P1", Title: "fill2", DedupKey: "f2"})

	// This P1 event is dropped because normal queue is full.
	disp.Emit(Event{RuleID: "R1", Severity: "P1", Title: "drop-me", DedupKey: "retry-after-drop"})
	if disp.DroppedCount() == 0 {
		t.Fatalf("expected drop when normal queue is full")
	}

	// Meanwhile a P0 event MUST still be admitted into the reserved P0 queue.
	disp.Emit(Event{RuleID: "SQLI-01", Severity: "P0", Title: "critical", DedupKey: "p0-1"})

	// Unblock worker and re-emit the previously dropped event: it MUST NOT be suppressed by cooldown.
	close(release)
	time.Sleep(50 * time.Millisecond)
	disp.Emit(Event{RuleID: "R1", Severity: "P1", Title: "retry-now", DedupKey: "retry-after-drop"})
	disp.Close()

	if p0Delivered.Load() != 1 {
		t.Fatalf("expected reserved P0 alert delivered, got %d", p0Delivered.Load())
	}
	if targetDelivered.Load() != 1 {
		t.Fatalf("expected previously dropped event to be admitted on retry (not suppressed by dedup), got %d", targetDelivered.Load())
	}
}

func TestWardSinkNoDuplicateFileWriteOnWebhookRetryAndVerdictPreserved(t *testing.T) {
	dir := t.TempDir()
	sigFile := filepath.Join(dir, "signals.jsonl")

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	sink := NewWardSink(config.WardSinkCfg{
		SignalsFile: sigFile,
		WebhookURL:  srv.URL,
	})
	ev := Event{
		ID:       "WD-FIXED-ID-1",
		RuleID:   "DB-02",
		Severity: "P0",
		Title:    "Outbound Bytes_sent spike",
	}
	enrichVerdict(&ev)
	if ev.Verdict != "SUSPICIOUS_VERIFY" {
		t.Fatalf("expected heuristic P0 DB-02 to default to SUSPICIOUS_VERIFY, got %s", ev.Verdict)
	}
	sig := mapEventToWardSignal(ev)
	if sig.Classification != "SUSPICIOUS" {
		t.Fatalf("expected Ward classification SUSPICIOUS for SUSPICIOUS_VERIFY, got %s", sig.Classification)
	}

	// Simulate 3 retries: first two fail webhook, third succeeds.
	_ = sink.Send(context.Background(), ev)
	_ = sink.Send(context.Background(), ev)
	if err := sink.Send(context.Background(), ev); err != nil {
		t.Fatalf("expected 3rd attempt to succeed, got %v", err)
	}

	raw, err := os.ReadFile(sigFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected exactly 1 JSONL line in signals file across 3 webhook retries, got %d", len(lines))
	}
	if !strings.Contains(lines[0], `"id":"WD-FIXED-ID-1"`) {
		t.Fatalf("expected stable event ID in signal file, got %s", lines[0])
	}
}
