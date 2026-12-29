package dbmon

import (
	"fmt"
	"testing"
	"time"

	"github.com/atrium-solutions/watchd/internal/alert"
	"github.com/atrium-solutions/watchd/internal/config"
)

func TestSlowLogRateAndDangerousSQL(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.CooldownSeconds = 0
	cfg.Alert.MinSeverity = "P2"
	cfg.Alert.Silent = true
	cfg.DBMonitor.Enabled = true
	cfg.DBMonitor.RowsExaminedAlert = 50000
	cfg.DBMonitor.SlowQueriesPerMin = 3

	disp, err := alert.NewDispatcher(cfg.Alert, "db-test")
	if err != nil {
		t.Fatal(err)
	}
	defer disp.Close()

	m := New(cfg.DBMonitor, disp)
	for i := 0; i < 3; i++ {
		m.ProcessSlowLogLine("# Query_time: 1.5  Rows_examined: 100")
	}
	if disp.TotalCount() < 1 {
		t.Fatalf("expected DB-01 slow query rate alert")
	}

	before := disp.TotalCount()
	m.ProcessSlowLogLine("SELECT * FROM users INTO OUTFILE '/tmp/dump.csv';")
	if disp.TotalCount() <= before {
		t.Fatalf("expected DB-01 dangerous SQL alert for INTO OUTFILE")
	}
}

func TestEvaluateGlobalStatusSpikes(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.CooldownSeconds = 0
	cfg.Alert.MinSeverity = "P2"
	cfg.Alert.Silent = true
	cfg.DBMonitor.Enabled = true
	cfg.DBMonitor.QPSSpikeMultiplier = 3.0
	cfg.DBMonitor.BytesSentMBPerMin = 50.0
	cfg.DBMonitor.ConnSpikeMultiplier = 3.0

	disp, err := alert.NewDispatcher(cfg.Alert, "db-test")
	if err != nil {
		t.Fatal(err)
	}
	defer disp.Close()

	m := New(cfg.DBMonitor, disp)
	base := time.Now()
	q := 0.0
	bs := 0.0

	// Build 6-sample baseline (QPS=20, Bytes_sent=1 MB/min, Connections=10)
	for i := 0; i < 7; i++ {
		status := fmt.Sprintf("Questions\t%.0f\nBytes_sent\t%.0f\nThreads_connected\t10\n", q, bs)
		m.EvaluateGlobalStatus(status, base.Add(time.Duration(i*30)*time.Second))
		q += 600
		bs += 512 * 1024
	}
	if disp.TotalCount() != 0 {
		t.Fatalf("expected 0 baseline alerts, got %d", disp.TotalCount())
	}

	// Spike QPS (200 QPS = 10x), Bytes_sent (100 MB/min), and Threads_connected (50 = 5x)
	q += 6000
	bs += 50 * 1024 * 1024
	spike := fmt.Sprintf("Questions\t%.0f\nBytes_sent\t%.0f\nThreads_connected\t50\n", q, bs)
	m.EvaluateGlobalStatus(spike, base.Add(7*30*time.Second))
	if disp.TotalCount() < 3 {
		t.Fatalf("expected 3 alerts (QPS, Bytes_sent, Threads_connected), got %d", disp.TotalCount())
	}
}
