package alert

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/NakliTechie/sec-watcher/internal/config"
)

func TestDispatcherSeverityCooldownAndJSONL(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "alerts.jsonl")
	cfg := config.AlertConfig{
		AlertLogFile:    logFile,
		CooldownSeconds: 60,
		MinSeverity:     "P1",
		Silent:          true,
		QueueSize:       16,
	}
	disp, err := NewDispatcher(cfg, "node-a")
	if err != nil {
		t.Fatal(err)
	}

	// P2 should be filtered out by MinSeverity=P1
	disp.Emit(Event{RuleID: "INFO-01", Severity: "P2", Title: "Ignored", DedupKey: "k1"})
	// P0 emitted once; duplicate within cooldown suppressed
	disp.Emit(Event{RuleID: "SQLI-01", Severity: "P0", Title: "SQLi", Details: "union select", DedupKey: "198.51.100.1"})
	disp.Emit(Event{RuleID: "SQLI-01", Severity: "P0", Title: "SQLi dup", Details: "union select", DedupKey: "198.51.100.1"})
	// Distinct dedup key emits
	disp.Emit(Event{RuleID: "CANARY-01", Severity: "P0", Title: "Canary", DedupKey: "key2"})
	disp.Close()

	if disp.TotalCount() != 2 {
		t.Fatalf("expected 2 emitted alerts, got %d", disp.TotalCount())
	}

	raw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSONL lines, got %d", len(lines))
	}
	var ev Event
	if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
		t.Fatalf("invalid JSONL: %v", err)
	}
	if ev.Host != "node-a" || ev.Verdict != "CONFIRMED_HOSTILE" || ev.Confidence != 98 || ev.ActionHint == "" {
		t.Fatalf("unexpected enriched event: %+v", ev)
	}
}

func TestHTTPSinksDeliveryAndRetry(t *testing.T) {
	var hits atomic.Int32
	var lastAuth atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if auth := r.Header.Get("Authorization"); auth != "" {
			lastAuth.Store(auth)
		}
		_, _ = io.Copy(io.Discard, r.Body)
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	t.Setenv("TEST_EMAIL_KEY", "secret-token")
	ev := Event{
		RuleID:     "SPOOF-01",
		Severity:   "P0",
		Verdict:    "CONFIRMED_HOSTILE",
		Confidence: 99,
		Title:      "Spoof test",
		Details:    "details",
		ActionHint: "block ip",
		Host:       "edge-1",
		Timestamp:  "2026-12-29T00:00:00Z",
	}

	// Test Slack sink retry on first 503
	slack := NewSlackSink(config.SlackSinkCfg{WebhookURL: srv.URL})
	if err := slack.Send(context.Background(), ev); err == nil {
		t.Fatalf("expected first 503 attempt to fail")
	}
	if err := slack.Send(context.Background(), ev); err != nil {
		t.Fatalf("expected second attempt to succeed, got %v", err)
	}

	// Test Email HTTP API sink
	email := NewEmailSink(config.EmailSinkCfg{
		Mode:      "http_api",
		Endpoint:  srv.URL,
		APIKeyEnv: "TEST_EMAIL_KEY",
		From:      "alerts@example.com",
		To:        []string{"ops@example.com"},
	})
	if err := email.Send(context.Background(), ev); err != nil {
		t.Fatalf("email HTTP sink failed: %v", err)
	}
	if got, _ := lastAuth.Load().(string); got != "Bearer secret-token" {
		t.Fatalf("expected Bearer auth header, got %q", got)
	}

	// Test SMS sink
	sms := NewSMSSink(config.SMSSinkCfg{
		Endpoint:  srv.URL,
		APIKeyEnv: "TEST_EMAIL_KEY",
		To:        []string{"+15550100"},
	})
	if err := sms.Send(context.Background(), ev); err != nil {
		t.Fatalf("sms sink failed: %v", err)
	}

	// Test GCP Pub/Sub sink (without GCE metadata)
	gcp := NewGCPSink(config.GCPSinkCfg{PubSubTopicURL: srv.URL})
	if err := gcp.Send(context.Background(), ev); err != nil {
		t.Fatalf("gcp sink failed: %v", err)
	}

	// Test AWS sink returns clear error when creds are unset
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	awsSink := NewAWSSink(config.AWSSinkCfg{
		SNSTopicARN:  "arn:aws:sns:us-east-1:123456789012:alerts",
		Region:       "us-east-1",
		AccessKeyEnv: "UNSET_AK",
		SecretKeyEnv: "UNSET_SK",
	})
	if err := awsSink.Send(context.Background(), ev); err == nil {
		t.Fatalf("expected error when AWS credentials are unset")
	}
}
