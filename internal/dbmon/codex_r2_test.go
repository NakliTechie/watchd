package dbmon

import (
	"testing"
	"time"

	"github.com/atrium-solutions/watchd/internal/alert"
	"github.com/atrium-solutions/watchd/internal/config"
)

func TestSlowQueryPrunesBeforeCapCheck(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.Alert.CooldownSeconds = 0
	cfg.DBMonitor.SlowQueriesPerMin = 1
	cfg.DBMonitor.RowsExaminedAlert = 9999999
	disp, _ := alert.NewDispatcher(cfg.Alert, "test-host")
	defer disp.Close()

	m := New(cfg.DBMonitor, disp)
	old := time.Now().Add(-2 * time.Minute)
	m.slowTimes = make([]time.Time, maxSlowTimestamps)
	for i := range m.slowTimes {
		m.slowTimes[i] = old
	}

	// Processing 1 fresh slow query after saturation + expiry must prune first and retain the new observation!
	m.ProcessSlowLogLine("# Query_time: 2.0 Rows_examined: 500")
	if len(m.slowTimes) != 1 {
		t.Fatalf("expected 1 retained fresh slow-query timestamp after pruning saturated expired slice, got %d", len(m.slowTimes))
	}
	if disp.TotalCount() != 1 {
		t.Fatalf("expected DB-01 slow-rate alert for the fresh query, got %d", disp.TotalCount())
	}
}

func TestPostgresFastQueriesDoNotTriggerSlowBurst(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.Alert.CooldownSeconds = 0
	cfg.DBMonitor.PostgresDurationAlertMs = 5000
	cfg.DBMonitor.SlowQueriesPerMin = 5
	disp, _ := alert.NewDispatcher(cfg.Alert, "test-host")
	defer disp.Close()

	m := New(cfg.DBMonitor, disp)
	for i := 0; i < 20; i++ {
		m.ProcessPostgresLogLine("2026-06-01 12:00:00 UTC LOG:  duration: 1.500 ms  statement: SELECT 1")
	}
	if disp.TotalCount() != 0 {
		t.Fatalf("expected 0 slow-query alerts for 20 fast (1.5ms) Postgres queries, got %d", disp.TotalCount())
	}
	if len(m.pgSlowTimes) != 0 {
		t.Fatalf("expected pgSlowTimes to remain empty for fast queries, got %d", len(m.pgSlowTimes))
	}
}
