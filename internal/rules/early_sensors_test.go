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

	// Stage 5 database foothold in SQL error log
	eng.ProcessSQLErrorLogLine(`2026-12-29 10:02:00 spid54 Client 10.240.1.9 executed: CREATE LOGIN rogue WITH PASSWORD='x'; ALTER SERVER ROLE sysadmin ADD MEMBER rogue`)

	// High-volume brute force against a single user_id
	for i := 0; i < 16; i++ {
		eng.ProcessNginxAccessLine(`198.51.100.88 - - [29/Dec/2026:10:03:00 +0000] "POST /v1/login?user_id=victim42 HTTP/1.1" 401 64 "-" "Mozilla/5.0"`)
	}

	if disp.TotalCount() < 4 {
		t.Fatalf("expected >= 4 alerts (IOC IP, base64 SQLi, SQL foothold, user_id brute force), got %d", disp.TotalCount())
	}
}
