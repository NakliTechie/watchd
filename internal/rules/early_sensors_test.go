package rules

import (
	"encoding/base64"
	"testing"

	"github.com/atrium-solutions/watchd/internal/alert"
	"github.com/atrium-solutions/watchd/internal/config"
)

func TestNginxAccessAndSQLErrorLogSensors(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.Alert.CooldownSeconds = 0
	cfg.Alert.MinSeverity = "P2"
	cfg.IOCs.AttackerIPs = []string{"203.0.113.55"}

	disp, err := alert.NewDispatcher(cfg.Alert, "test-host")
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}
	defer disp.Close()

	eng := New(cfg, disp)

	// Base64-encoded SQLi into forgotten provisioning endpoint
	b64 := base64.StdEncoding.EncodeToString([]byte("UNION SELECT password FROM users"))
	eng.ProcessNginxAccessLine(`203.0.113.55 - - [29/Dec/2026:10:00:00 +0000] "POST /v1/provision/legacy?blob=` + b64 + ` HTTP/1.1" 403 128 "-" "curl/8.4"`)

	// Database foothold and DDL escalation in SQL error log
	eng.ProcessSQLErrorLogLine(`2026-12-29 10:02:00 spid54 Client 10.240.1.9 executed: CREATE LOGIN rogue WITH PASSWORD='x'; ALTER SERVER ROLE sysadmin ADD MEMBER rogue`)

	// High-volume brute force against a single user_id
	for i := 0; i < 16; i++ {
		eng.ProcessNginxAccessLine(`198.51.100.88 - - [29/Dec/2026:10:03:00 +0000] "POST /v1/login?user_id=victim42 HTTP/1.1" 401 64 "-" "Mozilla/5.0"`)
	}

	// AI assistant credential/MCP config probe (404 + 200 exposure)
	eng.ProcessNginxAccessLine(`198.51.100.77 - - [29/Dec/2026:10:04:00 +0000] "GET /.claude/.credentials.json HTTP/1.1" 200 512 "-" "Mozilla/5.0"`)
	eng.ProcessNginxAccessLine(`198.51.100.77 - - [29/Dec/2026:10:04:05 +0000] "GET /.mcp.json HTTP/1.1" 404 128 "-" "Mozilla/5.0"`)

	if disp.TotalCount() < 6 {
		t.Fatalf("expected >= 6 alerts (IOC IP, base64 SQLi, SQL foothold, user_id brute force, 2 AI config probes), got %d", disp.TotalCount())
	}
}
