package feeds

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSyncThreatDefenceAndGenerateDecoy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/feeds/ipv4.txt":
			_, _ = w.Write([]byte("# comment\n203.0.113.10\n198.51.100.7\nnot-an-ip\n"))
		case "/feeds/user_agents.txt":
			_, _ = w.Write([]byte("# ua list\nNeuroSploit/2.0\nHexStrike-Agent\n"))
		case "/exposure/artex-proxy-pool.csv":
			_, _ = w.Write([]byte("ip,first_seen\n198.51.100.7,2026-12-20\n203.0.113.99,2026-12-28\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res, err := SyncThreatDefence(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("SyncThreatDefence: %v", err)
	}
	if res.IPCount != 3 {
		t.Fatalf("expected 3 deduplicated IPv4s, got %d (%v)", res.IPCount, res.Bundle.AttackerIPs)
	}
	if res.UACount != 2 || len(res.Bundle.RegexRules) != 1 {
		t.Fatalf("expected 2 UAs compiled into 1 regex rule, got uas=%d rules=%d", res.UACount, len(res.Bundle.RegexRules))
	}
	if len(res.BundleSHA) != 64 {
		t.Fatalf("expected 64-char sha256, got %q", res.BundleSHA)
	}

	d1, err := GenerateDecoyEnv()
	if err != nil {
		t.Fatalf("GenerateDecoyEnv: %v", err)
	}
	d2, err := GenerateDecoyEnv()
	if err != nil {
		t.Fatalf("GenerateDecoyEnv 2: %v", err)
	}
	if len(d1.CanaryKeys) != 2 || d1.CanaryKeys[0] == d2.CanaryKeys[0] {
		t.Fatalf("expected 2 unique randomized canary keys per install")
	}
	if !strings.Contains(d1.EnvContent, d1.CanaryKeys[0]) {
		t.Fatalf("expected decoy .env to contain generated canary key")
	}
}
