package hunt

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArchiveTopLevelMemberFilenameMatchesIndicator(t *testing.T) {
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "bundle.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Create("shell.php")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("<?php echo 1; ?>"))
	_ = zw.Close()
	_ = f.Close()

	rep := Run([]string{zipPath}, []Indicator{
		{Value: "shell.php", Tier: "PRIMARY", Kind: "filename"},
	})
	if rep.PrimaryHits != 1 {
		t.Fatalf("expected 1 filename PRIMARY hit for top-level zip member shell.php, got %d (hits=%+v)", rep.PrimaryHits, rep.Hits)
	}
}

func TestRotationOnlyJoinsQualifyingWindowAndRejectsBareUARelay(t *testing.T) {
	baseTS := int64(1798500000)
	// 4 IPs share session within 100s window, plus 1 stale IP 10 hours earlier.
	evs := []WebEvent{
		{TS: baseTS - 36000, IP: "198.51.199.99", Status: 200, Session: "sess-win"},
		{TS: baseTS, IP: "198.51.100.1", Status: 200, Session: "sess-win"},
		{TS: baseTS + 10, IP: "203.0.113.2", Status: 200, Session: "sess-win"},
		{TS: baseTS + 20, IP: "192.0.2.3", Status: 200, Session: "sess-win"},
		{TS: baseTS + 30, IP: "198.51.101.4", Status: 200, Session: "sess-win"},
	}
	camps := DetectRotation(evs, 4, 3600, 600)
	if len(camps) != 1 || len(camps[0].IPs) != 4 {
		t.Fatalf("expected only the 4 in-window IPs joined (excluding 10h-old IP), got %+v", camps)
	}
	for _, ip := range camps[0].IPs {
		if ip == "198.51.199.99" {
			t.Fatalf("stale outside-window IP 198.51.199.99 should not be joined")
		}
	}

	// Bare UA-only relay handoff must NOT join unrelated users.
	uaOnly := []WebEvent{
		{TS: baseTS, IP: "198.51.100.5", Status: 403, UA: "Mozilla/5.0"},
		{TS: baseTS + 15, IP: "203.0.113.6", Status: 200, UA: "Mozilla/5.0"},
	}
	if got := DetectRotation(uaOnly, 4, 3600, 600); len(got) != 0 {
		t.Fatalf("expected 0 campaigns for bare UA-only relay, got %+v", got)
	}
}

func TestLLMGatewayScopedToolsAndIdentitySeparation(t *testing.T) {
	// Unrelated JSON objects with "name" matching tool names must NOT trigger; client request.user must NOT overwrite top-level user.
	sample := strings.Join([]string{
		`{"user":"alice","customer":{"name":"record_fact"},"item":{"name":"report_finding"},"extra":{"name":"shell_send"}}`,
		`{"api_key_alias":"auth-key","user":"gateway-auth-user","request":{"user":"spoofed-user","tools":[{"type":"function","function":{"name":"record_fact"}},{"type":"function","function":{"name":"report_finding"}},{"type":"function","function":{"name":"shell_send"}}]}}`,
	}, "\n") + "\n"

	rep := HuntLLMGateway(strings.NewReader(sample))
	if rep.ScanError != "" {
		t.Fatalf("unexpected scan error: %s", rep.ScanError)
	}
	if len(rep.Hits) != 1 {
		t.Fatalf("expected exactly 1 hit (scoped tools only), got %d (%+v)", len(rep.Hits), rep.Hits)
	}
	if rep.Hits[0].Identity["user"] != "gateway-auth-user" {
		t.Fatalf("expected authenticated user preserved, got %+v", rep.Hits[0].Identity)
	}
	if rep.Hits[0].ClientIdentity["user"] != "spoofed-user" {
		t.Fatalf("expected client-supplied identity separated, got %+v", rep.Hits[0].ClientIdentity)
	}
}

func TestScorecardEvaluatesDetectorsIndependently(t *testing.T) {
	sc := RunEmulationScorecard()
	if !sc.SessionDetectorCaught || !sc.JA4DetectorCaught || !sc.RelayDetectorCaught || !sc.GatewayDetectorCaught || sc.BenignSharedInfraFP != 0 || !sc.AllCaught {
		t.Fatalf("expected all independent scorecard checks to pass, got %+v", sc)
	}
}
