package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/atrium-solutions/watchd/internal/alert"
	"github.com/atrium-solutions/watchd/internal/config"
	"github.com/atrium-solutions/watchd/internal/dbmon"
	"github.com/atrium-solutions/watchd/internal/rules"
)

func TestRouteHandlerCoversEveryAcceptedLogTypeIncludingMySQLSlowCustomRules(t *testing.T) {
	dir := t.TempDir()
	bundle := `{
  "version": "route-test",
  "regex_rules": [
    {"id": "CUST-MYSQL-01", "severity": "P0", "title": "Custom MySQL Slow Rule", "log_type": "mysql_slow", "pattern": "SECRET_SLOW_MARKER"},
    {"id": "CUST-ANY-01", "severity": "P1", "title": "Custom Any Rule", "log_type": "any", "pattern": "ANY_STREAM_MARKER"}
  ]
}`
	if err := os.WriteFile(filepath.Join(dir, "custom.json"), []byte(bundle), 0640); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.Alert.CooldownSeconds = 0
	cfg.Alert.MinSeverity = "P2"
	cfg.RulesDir = dir

	allTypes := []string{"http_json", "nginx_access", "sql_errorlog", "audit_delim", "audit_csv", "mysql_slow", "smtp", "ssh_auth", "syslog"}
	for _, lt := range allTypes {
		if !config.IsValidLogType(lt) {
			t.Fatalf("expected %q to be valid log type", lt)
		}
		disp, err := alert.NewDispatcher(cfg.Alert, "test-host")
		if err != nil {
			t.Fatal(err)
		}
		eng := rules.New(cfg, disp)
		dbm := dbmon.New(cfg.DBMonitor, disp)
		dbm.SetSlowLogRuleHook(func(line string) {
			eng.EvalCustomRules("mysql_slow", line)
		})

		h, err := routeHandler(lt, eng, dbm)
		if err != nil {
			disp.Close()
			t.Fatalf("routeHandler(%q) failed: %v", lt, err)
		}

		// For nginx_access, provide a valid combined line so the parser doesn't reject it before custom rules.
		line := "ANY_STREAM_MARKER"
		if lt == "nginx_access" {
			line = `198.51.100.1 - - [01/May/2026:12:00:00 +0000] "GET /ANY_STREAM_MARKER HTTP/1.1" 200 10 "-" "curl"`
		}
		h(line)
		if disp.TotalCount() < 1 {
			disp.Close()
			t.Fatalf("expected log_type %q to evaluate custom 'any' rule, got 0 alerts", lt)
		}

		if lt == "mysql_slow" {
			before := disp.TotalCount()
			h("# Query_time: 1.2 Rows_examined: 10\nSELECT 'SECRET_SLOW_MARKER';")
			if disp.TotalCount() <= before {
				disp.Close()
				t.Fatalf("expected mysql_slow custom rule CUST-MYSQL-01 to fire")
			}
		}
		disp.Close()
	}
}
