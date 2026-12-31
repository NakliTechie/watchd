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
	reRowsExamined   = regexp.MustCompile(`Rows_examined:\s*(\d+)`)
	reDangerousSQL   = regexp.MustCompile(`(?i)\b(information_schema|into\s+outfile|into\s+dumpfile|load_file\s*\()`)
	rePGDurationMs   = regexp.MustCompile(`(?i)duration:\s*([0-9]+(?:\.[0-9]+)?)\s*ms`)
	rePGDangerousSQL = regexp.MustCompile(`(?i)\b(copy\s+.*\s+to\s+program|pg_read_file\s*\(|pg_ls_dir\s*\(|pg_sleep\s*\(|lo_import\s*\(|lo_export\s*\()`)
)

type Monitor struct {
	cfg               config.DBMonitorCfg
	disp              *alert.Dispatcher
	slowLogHook       func(string)
	linesScanned      atomic.Int64
	incompleteSamples atomic.Int64
	mu                sync.Mutex
	slowTimes         []time.Time
	pgSlowTimes       []time.Time
	lastQ             float64
	lastQPoll         time.Time
	lastBytes         float64
	lastBytesPoll     time.Time
	qpsHistory        []float64
	conHistory        []float64
	pgConHistory      []float64
}

func New(cfg config.DBMonitorCfg, disp *alert.Dispatcher) *Monitor {
	return &Monitor{cfg: cfg, disp: disp}
}

// SetSlowLogRuleHook registers a callback (typically rules.Engine.EvalCustomRules for "mysql_slow")
// invoked on every slow-log line in both live tailing and offline scan modes.
func (m *Monitor) SetSlowLogRuleHook(fn func(string)) {
	m.mu.Lock()
	m.slowLogHook = fn
	m.mu.Unlock()
}

// HasSlowLogRuleHook reports whether a custom-rule hook is attached to ProcessSlowLogLine.
func (m *Monitor) HasSlowLogRuleHook() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.slowLogHook != nil
}

func (m *Monitor) LinesScanned() int64 {
	return m.linesScanned.Load()
}

func (m *Monitor) IncompleteSamples() int64 {
	return m.incompleteSamples.Load()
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
	if m.cfg.PostgresLogPath != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tailer.Tail(ctx, m.cfg.PostgresLogPath, m.ProcessPostgresLogLine)
		}()
	}
	if m.cfg.PollPostgresActivity && len(m.cfg.PostgresCommand) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m.pollPostgresLoop(ctx)
		}()
	}
	wg.Wait()
}

// ProcessSlowLogLine inspects a MySQL slow or general log line for DB-01 patterns
// and invokes any registered custom-rule hook.
func (m *Monitor) ProcessSlowLogLine(line string) {
	m.linesScanned.Add(1)
	m.mu.Lock()
	hook := m.slowLogHook
	m.mu.Unlock()
	if hook != nil {
		hook(line)
	}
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
		cutoff := now.Add(-1 * time.Minute)
		keep := m.slowTimes[:0]
		for _, t := range m.slowTimes {
			if t.After(cutoff) {
				keep = append(keep, t)
			}
		}
		m.slowTimes = keep
		if len(m.slowTimes) < maxSlowTimestamps {
			m.slowTimes = append(m.slowTimes, now)
		}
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
// Each cumulative counter is validated for presence independently so incomplete samples never
// zero-corrupt baselines or fabricate spikes on the next poll.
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
	q, okQ := vals["Questions"]
	bs, okBS := vals["Bytes_sent"]
	tc, okTC := vals["Threads_connected"]

	if !okQ || !okBS {
		m.incompleteSamples.Add(1)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if okQ {
		if !m.lastQPoll.IsZero() && now.After(m.lastQPoll) {
			dt := now.Sub(m.lastQPoll).Seconds()
			if dt > 0 && q >= m.lastQ {
				qps := (q - m.lastQ) / dt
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
				m.qpsHistory = appendCap(m.qpsHistory, qps, 30)
			}
		}
		m.lastQ = q
		m.lastQPoll = now
	}

	if okBS {
		if !m.lastBytesPoll.IsZero() && now.After(m.lastBytesPoll) {
			dt := now.Sub(m.lastBytesPoll).Seconds()
			if dt > 0 && bs >= m.lastBytes {
				mbPerMin := ((bs - m.lastBytes) / (1024 * 1024)) * (60.0 / dt)
				if mbPerMin >= m.cfg.BytesSentMBPerMin {
					m.disp.Emit(alert.Event{
						RuleID:   "DB-02",
						Severity: "P0",
						Title:    "Database Outbound Data Spike (Bytes_sent)",
						Details:  fmt.Sprintf("MySQL Bytes_sent=%.1f MB/min (threshold %.1f MB/min)", mbPerMin, m.cfg.BytesSentMBPerMin),
						DedupKey: "bytes_sent",
					})
				}
			}
		}
		m.lastBytes = bs
		m.lastBytesPoll = now
	}

	if okTC && tc > 0 {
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

// ProcessPostgresLogLine inspects a PostgreSQL server log line for slow-query spikes and dangerous SQL (DB-04).
func (m *Monitor) ProcessPostgresLogLine(line string) {
	m.linesScanned.Add(1)
	now := time.Now()
	if mm := rePGDurationMs.FindStringSubmatch(line); len(mm) == 2 {
		durMs, _ := strconv.ParseFloat(mm[1], 64)
		threshMs := m.cfg.PostgresDurationAlertMs
		if threshMs <= 0 {
			threshMs = 5000
		}
		if durMs >= threshMs {
			m.disp.Emit(alert.Event{
				RuleID:   "DB-04",
				Severity: "P1",
				Title:    "PostgreSQL Slow Query Spike (duration)",
				Details:  fmt.Sprintf("PostgreSQL query duration=%.1f ms (threshold %.1f ms)", durMs, threshMs),
				DedupKey: "pg_slow_dur",
			})
			m.mu.Lock()
			cutoff := now.Add(-1 * time.Minute)
			keep := m.pgSlowTimes[:0]
			for _, t := range m.pgSlowTimes {
				if t.After(cutoff) {
					keep = append(keep, t)
				}
			}
			m.pgSlowTimes = keep
			if len(m.pgSlowTimes) < maxSlowTimestamps {
				m.pgSlowTimes = append(m.pgSlowTimes, now)
			}
			cnt := len(m.pgSlowTimes)
			m.mu.Unlock()
			rateThresh := m.cfg.SlowQueriesPerMin
			if rateThresh <= 0 {
				rateThresh = 20
			}
			if cnt >= rateThresh {
				m.disp.Emit(alert.Event{
					RuleID:   "DB-04",
					Severity: "P1",
					Title:    "PostgreSQL Slow Query Rate Burst",
					Details:  fmt.Sprintf("%d slow PostgreSQL queries in the last 60s (threshold %d)", cnt, rateThresh),
					DedupKey: "pg_slow_rate",
				})
			}
		}
	}
	if kw := rePGDangerousSQL.FindString(line); kw != "" {
		m.disp.Emit(alert.Event{
			RuleID:   "DB-04",
			Severity: "P0",
			Title:    "Dangerous PostgreSQL Statement (COPY TO PROGRAM / pg_read_file / pg_sleep)",
			Details:  fmt.Sprintf("Matched dangerous PostgreSQL pattern %q", strings.TrimSpace(kw)),
			DedupKey: "pg_dangerous|" + strings.ToLower(strings.TrimSpace(kw)),
		})
	}
}

func (m *Monitor) pollPostgresLoop(ctx context.Context) {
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
			out, err := exec.CommandContext(pollCtx, m.cfg.PostgresCommand[0], m.cfg.PostgresCommand[1:]...).Output()
			cancel()
			if err != nil {
				continue
			}
			m.EvaluatePostgresActivity(string(out), time.Now())
		}
	}
}

// EvaluatePostgresActivity parses `psql -t -A` output (`total|active|locked`) from pg_stat_activity (DB-05).
func (m *Monitor) EvaluatePostgresActivity(output string, now time.Time) {
	line := strings.TrimSpace(output)
	if line == "" {
		return
	}
	parts := strings.Split(line, "|")
	if len(parts) < 2 {
		parts = strings.Fields(line)
	}
	if len(parts) < 2 {
		return
	}
	total, err1 := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64)
	active, err2 := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
	if err1 != nil || err2 != nil {
		return
	}
	var locked float64
	if len(parts) >= 3 {
		locked, _ = strconv.ParseFloat(strings.TrimSpace(parts[2]), 64)
	}

	activeThresh := float64(m.cfg.PostgresActiveAlert)
	if activeThresh <= 0 {
		activeThresh = 50
	}
	if active >= activeThresh {
		m.disp.Emit(alert.Event{
			RuleID:   "DB-05",
			Severity: "P1",
			Title:    "PostgreSQL Active Query Spike (pg_stat_activity)",
			Details:  fmt.Sprintf("pg_stat_activity active=%.0f total=%.0f locked=%.0f (threshold %.0f)", active, total, locked, activeThresh),
			DedupKey: "pg_active_spike",
		})
	}
	if locked >= 10 {
		m.disp.Emit(alert.Event{
			RuleID:   "DB-05",
			Severity: "P1",
			Title:    "PostgreSQL Lock Contention Storm (pg_stat_activity)",
			Details:  fmt.Sprintf("pg_stat_activity lock-waiting sessions=%.0f (total=%.0f)", locked, total),
			DedupKey: "pg_lock_storm",
		})
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if total > 0 {
		if len(m.pgConHistory) >= 5 {
			avg := mean(m.pgConHistory)
			mult := m.cfg.ConnSpikeMultiplier
			if mult <= 0 {
				mult = 3.0
			}
			if avg > 5 && total > avg*mult {
				m.disp.Emit(alert.Event{
					RuleID:   "DB-05",
					Severity: "P1",
					Title:    "PostgreSQL Connection Spike (pg_stat_activity)",
					Details:  fmt.Sprintf("PostgreSQL connections=%.0f vs rolling avg=%.1f (%.1fx)", total, avg, total/avg),
					DedupKey: "pg_conn_spike",
				})
			}
		}
		m.pgConHistory = appendCap(m.pgConHistory, total, 30)
	}
}
