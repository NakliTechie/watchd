package alert

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/atrium-solutions/watchd/internal/config"
)

func TestWardSinkFileAndWebhook(t *testing.T) {
	dir := t.TempDir()
	sigFile := filepath.Join(dir, "watchd-signals.jsonl")

	var gotAuth string
	var gotSig WardSignal
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&gotSig); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	t.Setenv("TEST_WARD_TOKEN", "tok-123")
	sink := NewWardSink(config.WardSinkCfg{
		SignalsFile:    sigFile,
		WebhookURL:     srv.URL + "/watchd/signal",
		BearerTokenEnv: "TEST_WARD_TOKEN",
	})

	ev := Event{
		Host:     "staging-api.internal.example",
		RuleID:   "NGINX-SQLI-PROBE",
		Severity: "P0",
		Verdict:  "CONFIRMED_HOSTILE",
		Title:    "Encoded SQLi probe on /v1/provision/legacy",
		Meta:     map[string]string{"path": "/v1/provision/legacy", "ip": "10.240.9.9"},
	}
	if err := sink.Send(context.Background(), ev); err != nil {
		t.Fatalf("WardSink.Send failed: %v", err)
	}
	if gotAuth != "Bearer tok-123" {
		t.Fatalf("unexpected auth header: %q", gotAuth)
	}
	if gotSig.Kind != "sqli_probe" || gotSig.Severity != "critical" || gotSig.Asset != "/v1/provision/legacy" {
		t.Fatalf("unexpected signal payload: %+v", gotSig)
	}

	raw, err := os.ReadFile(sigFile)
	if err != nil {
		t.Fatalf("read signals file: %v", err)
	}
	if !strings.Contains(string(raw), `"asset":"/v1/provision/legacy"`) {
		t.Fatalf("expected JSONL signal in file, got %s", string(raw))
	}

	// Refuse symlink write
	linkPath := filepath.Join(dir, "link.jsonl")
	if err := os.Symlink(sigFile, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	badSink := NewWardSink(config.WardSinkCfg{SignalsFile: linkPath})
	if err := badSink.Send(context.Background(), ev); err == nil {
		t.Fatalf("expected symlink refusal error")
	}
}
