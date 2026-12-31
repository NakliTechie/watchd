package dbmon

import (
	"testing"
	"time"

	"github.com/atrium-solutions/watchd/internal/alert"
	"github.com/atrium-solutions/watchd/internal/config"
)

func TestMySQLIncompleteStatusDoesNotCorruptBaselines(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.Alert.CooldownSeconds = 0
	cfg.DBMonitor.BytesSentMBPerMin = 50.0

	disp, _ := alert.NewDispatcher(cfg.Alert, "db-test")
	defer disp.Close()
	m := New(cfg.DBMonitor, disp)

	t0 := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	// Valid sample 1: 100 MB cumulative Bytes_sent
	m.EvaluateGlobalStatus("Questions\t1000\nBytes_sent\t104857600\nThreads_connected\t10\n", t0)

	// Incomplete sample missing Bytes_sent (e.g. truncated mysql output)
	m.EvaluateGlobalStatus("Questions\t1050\nThreads_connected\t10\n", t0.Add(30*time.Second))
	if m.IncompleteSamples() != 1 {
		t.Fatalf("expected IncompleteSamples() == 1, got %d", m.IncompleteSamples())
	}

	// Next valid sample with only +1 MB sent: must NOT fabricate a 101 MB/min spike from a zeroed baseline!
	m.EvaluateGlobalStatus("Questions\t1100\nBytes_sent\t105906176\nThreads_connected\t10\n", t0.Add(60*time.Second))
	if disp.TotalCount() != 0 {
		t.Fatalf("expected 0 false Bytes_sent spike alerts after incomplete sample, got %d", disp.TotalCount())
	}
}
