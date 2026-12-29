package dbmon

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/atrium-solutions/watchd/internal/alert"
	"github.com/atrium-solutions/watchd/internal/config"
	"github.com/atrium-solutions/watchd/internal/tailer"
)

const maxSlowTimestamps = 5000

var (
	reRowsExamined = regexp.MustCompile(`Rows_examined:\s*(\d+)`)
	reDangerousSQL = regexp.MustCompile(`(?i)\b(information_schema|into\s+outfile|into\s+dumpfile|load_file\s*\()`)
)

type Monitor struct {
	cfg          config.DBMonitorCfg
	disp         *alert.Dispatcher
	linesScanned atomic.Int64
	mu           sync.Mutex
	slowTimes    []time.Time
	lastQ        float64
	lastBytes    float64
	lastPoll     time.Time
	qpsHistory   []float64
	conHistory   []float64
}

func New(cfg config.DBMonitorCfg, disp *alert.Dispatcher) *Monitor {
	return &Monitor{cfg: cfg, disp: disp}
}

func (m *Monitor) LinesScanned() int64 {
	return m.linesScanned.Load()
}

// Run blocks until ctx is cancelled so callers can join it cleanly before shutting down the dispatcher.
func (m *Monitor) Run(ctx context.Context) {
	if !m.cfg.Enabled {
		return
	}
	var wg sync.WaitGroup
	if m.cfg.SlowLogPath != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tailer.Tail(ctx, m.cfg.SlowLogPath, m.ProcessSlowLogLine)
		}()
	}
	if m.cfg.PollMySQLStatus && len(m.cfg.MySQLCommand) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m.pollStatusLoop(ctx)
		}()
	}
	wg.Wait()
}

// ProcessSlowLogLine inspects a MySQL slow or general log line for DB-01 patterns.
func (m *Monitor) ProcessSlowLogLine(line string) {
	m.linesScanned.Add(1)
	now := time.Now()
	if mm := reRowsExamined.FindStringSubmatch(line); len(mm) == 2 {
		rows, _ := strconv.ParseInt(mm[1], 10, 64)
		if rows >= m.cfg.RowsExaminedAlert {
			m.disp.Emit(alert.Event{
				RuleID:   "DB-01",
				Severity: "P0",
				Title:    "MySQL Bulk Scan / Dump Spike (Rows_examined)",
				Details:  fmt.Sprintf("Single query examined %d rows (threshold %d)", rows, m.cfg.RowsExaminedAlert),
				DedupKey: "rows_examined",
			})
		}
		m.mu.Lock()
		if len(m.slowTimes) < maxSlowTimestamps {
			m.slowTimes = append(m.slowTimes, now)
		}
		cutoff := now.Add(-1 * time.Minute)
		keep := m.slowTimes[:0]
		for _, t := range m.slowTimes {
			if t.After(cutoff) {
				keep = append(keep, t)
			}
		}
		m.slowTimes = keep
		cnt := len(m.slowTimes)
		m.mu.Unlock()
		if cnt >= m.cfg.SlowQueriesPerMin {
			m.disp.Emit(alert.Event{
				RuleID:   "DB-01",
				Severity: "P1",
				Title:    "MySQL Slow Query Rate Spike",
				Details:  fmt.Sprintf("%d slow queries in the last 60s (threshold %d)", cnt, m.cfg.SlowQueriesPerMin),
				DedupKey: "slow_rate",
			})
		}
	}
	if kw := reDangerousSQL.FindString(line); kw != "" {
		m.disp.Emit(alert.Event{
			RuleID:   "DB-01",
			Severity: "P0",
			Title:    "Dangerous DB Query (information_schema / OUTFILE / LOAD_FILE)",
			Details:  fmt.Sprintf("Matched dangerous SQL keyword %q", strings.TrimSpace(kw)),
			DedupKey: "dangerous_sql|" + strings.ToLower(strings.TrimSpace(kw)),
		})
	}
}

func (m *Monitor) pollStatusLoop(ctx context.Context) {
	interval := time.Duration(m.cfg.PollIntervalSeconds) * time.Second
	if interval < 5*time.Second {
		interval = 30 * time.Second
	}
	tk := time.NewTicker(interval)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			pollCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			out, err := exec.CommandContext(pollCtx, m.cfg.MySQLCommand[0], m.cfg.MySQLCommand[1:]...).Output()
			cancel()
			if err != nil {
				continue
			}
			m.EvaluateGlobalStatus(string(out), time.Now())
		}
	}
}

// EvaluateGlobalStatus parses tab/space-separated `SHOW GLOBAL STATUS` output for DB-02 & DB-03.
func (m *Monitor) EvaluateGlobalStatus(output string, now time.Time) {
	vals := make(map[string]float64)
	for _, line := range strings.Split(output, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 {
			if v, err := strconv.ParseFloat(f[1], 64); err == nil {
				vals[f[0]] = v
			}
		}
	}
	q := vals["Questions"]
	bs := vals["Bytes_sent"]
	tc := vals["Threads_connected"]

	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.lastPoll.IsZero() && now.After(m.lastPoll) {
		dt := now.Sub(m.lastPoll).Seconds()
		if dt > 0 && q >= m.lastQ && bs >= m.lastBytes {
			qps := (q - m.lastQ) / dt
			mbPerMin := ((bs - m.lastBytes) / (1024 * 1024)) * (60.0 / dt)

			if len(m.qpsHistory) >= 5 {
				avg := mean(m.qpsHistory)
				if avg > 10 && qps > avg*m.cfg.QPSSpikeMultiplier {
					m.disp.Emit(alert.Event{
						RuleID:   "DB-02",
						Severity: "P1",
						Title:    "Database QPS Spike Detected",
						Details:  fmt.Sprintf("Current QPS=%.1f vs rolling avg=%.1f (%.1fx)", qps, avg, qps/avg),
						DedupKey: "qps_spike",
					})
				}
			}
			if mbPerMin >= m.cfg.BytesSentMBPerMin {
				m.disp.Emit(alert.Event{
					RuleID:   "DB-02",
					Severity: "P0",
					Title:    "Database Outbound Data Spike (Bytes_sent)",
					Details:  fmt.Sprintf("MySQL Bytes_sent=%.1f MB/min (threshold %.1f MB/min)", mbPerMin, m.cfg.BytesSentMBPerMin),
					DedupKey: "bytes_sent",
				})
			}
			m.qpsHistory = appendCap(m.qpsHistory, qps, 30)
		}
	}
	if tc > 0 {
		if len(m.conHistory) >= 5 {
			avg := mean(m.conHistory)
			if avg > 5 && tc > avg*m.cfg.ConnSpikeMultiplier {
				m.disp.Emit(alert.Event{
					RuleID:   "DB-03",
					Severity: "P1",
					Title:    "Database Connection Spike (Threads_connected)",
					Details:  fmt.Sprintf("Threads_connected=%.0f vs rolling avg=%.1f (%.1fx)", tc, avg, tc/avg),
					DedupKey: "conn_spike",
				})
			}
		}
		m.conHistory = appendCap(m.conHistory, tc, 30)
	}
	m.lastQ = q
	m.lastBytes = bs
	m.lastPoll = now
}

func appendCap(s []float64, v float64, max int) []float64 {
	s = append(s, v)
	if len(s) > max {
		return s[len(s)-max:]
	}
	return s
}

func mean(s []float64) float64 {
	if len(s) == 0 {
		return 0
	}
	var sum float64
	for _, v := range s {
		sum += v
	}
	return sum / float64(len(s))
}
