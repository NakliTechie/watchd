package hunt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRotationJA4WindowLocalErrorRatioAndDisjointCampaigns(t *testing.T) {
	baseTS := int64(1798500000)

	// Earlier clean traffic (10x 200 OK) at t=0 followed 3 hours later by 5x 404 errors across 4 /24s.
	// With window-local error ratio, the later 1h window has 100% errors (>=5 reqs) and MUST be detected,
	// whereas global error ratio (5/15 = 33%) would have missed it!
	ips := []string{"198.51.100.1", "203.0.113.2", "192.0.2.3", "198.51.101.4"}
	var evs []WebEvent
	for idx, ip := range ips {
		for k := 0; k < 10; k++ {
			evs = append(evs, WebEvent{TS: baseTS + int64(idx*5+k), IP: ip, Status: 200, JA4: "t13d-ja4-win"})
		}
		for k := 0; k < 5; k++ {
			evs = append(evs, WebEvent{TS: baseTS + 10800 + int64(idx*5+k), IP: ip, Status: 404, JA4: "t13d-ja4-win"})
		}
	}
	camps := DetectRotation(evs, 4, 3600, 600)
	if len(camps) != 1 || !containsReason(camps[0].Reasons, "shared_ja4_high_error_rotation") {
		t.Fatalf("expected window-local JA4 error ratio to detect later error burst, got %+v", camps)
	}
	if camps[0].StartTS < baseTS+10800 {
		t.Fatalf("expected campaign StartTS in later window (>=%d), got %d", baseTS+10800, camps[0].StartTS)
	}

	// Two disjoint session campaigns separated by 5 hours must NOT be merged into one campaign.
	var disjoint []WebEvent
	for i, ip := range ips {
		disjoint = append(disjoint, WebEvent{TS: baseTS + int64(i*10), IP: ip, Status: 200, Session: "sess-disjoint"})
		disjoint = append(disjoint, WebEvent{TS: baseTS + 18000 + int64(i*10), IP: ip, Status: 200, Session: "sess-disjoint"})
	}
	disCamps := DetectRotation(disjoint, 4, 3600, 600)
	if len(disCamps) != 2 {
		t.Fatalf("expected 2 separate disjoint campaigns, got %d (%+v)", len(disCamps), disCamps)
	}
}

func TestHuntPreservesAccumulatedEvidenceOnScanError(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "partial.log")
	// Line 1 has a PRIMARY IOC match; Line 2 exceeds bufio.Scanner's 4 MiB limit to trigger bufio.ErrTooLong.
	content := "2026-06-01T12:00:00Z src=198.51.100.77 action=login\n" + strings.Repeat("A", 5*1024*1024) + "\n"
	if err := os.WriteFile(p, []byte(content), 0640); err != nil {
		t.Fatal(err)
	}
	rep := Run([]string{p}, []Indicator{{Value: "198.51.100.77", Tier: "PRIMARY", Kind: "ip"}})
	if rep.PrimaryHits != 1 {
		t.Fatalf("expected accumulated PRIMARY hit to be preserved despite mid-file scan error, got %d (rep=%+v)", rep.PrimaryHits, rep)
	}
	if len(rep.Incomplete) != 1 || rep.Incomplete[0].File != p {
		t.Fatalf("expected file recorded in Incomplete, got %+v", rep.Incomplete)
	}
	if rep.ExitCode != 1 {
		t.Fatalf("expected ExitCode=1 when PRIMARY evidence was found on partial scan, got %d", rep.ExitCode)
	}
}

func TestScorecardBenignSharedJA4AndGatewayToolSeparation(t *testing.T) {
	sc := RunEmulationScorecard()
	if !sc.AllCaught || sc.BenignSharedInfraFP != 0 || !sc.GatewayDetectorCaught {
		t.Fatalf("expected enhanced scorecard to pass with 0 benign FP, got %+v", sc)
	}
}
