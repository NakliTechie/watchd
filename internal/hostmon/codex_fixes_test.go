package hostmon

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/atrium-solutions/watchd/internal/alert"
	"github.com/atrium-solutions/watchd/internal/config"
)

func TestProcNetTCPIgnoresInboundConnectionsToListeningPorts(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.Alert.CooldownSeconds = 0
	cfg.HostMonitor.StrictNoExternalTCP = true
	cfg.HostMonitor.NewExtIPsBurstPer5m = 2

	disp, _ := alert.NewDispatcher(cfg.Alert, "test-host")
	defer disp.Close()
	hm := New(cfg.HostMonitor, nil, disp)

	// Local port 443 (01BB) is in TCP_LISTEN (0A); 20 public clients connected to :443 are INBOUND, not outbound!
	sample := "  sl local_address rem_address st\n" +
		"   0: 00000000:01BB 00000000:0000 0A\n" +
		"   1: 0100000A:01BB 0A6433C6:C350 01\n" +
		"   2: 0100000A:01BB 0B6433C6:C351 01\n" +
		"   3: 0100000A:0050 0C6433C6:C352 01\n" // port 80 (< 32768) unknown direction
	hm.EvaluateProcNetTCP(sample, time.Now())
	if disp.TotalCount() != 0 {
		t.Fatalf("expected 0 outbound alerts for inbound HTTPS/HTTP clients, got %d", disp.TotalCount())
	}
	if hm.UnknownDirConnsCount() != 1 {
		t.Fatalf("expected 1 unknown-direction connection for port 80 without LISTEN line, got %d", hm.UnknownDirConnsCount())
	}
}

func TestAgenticAdminSprayCorrelatesByPIDNotSharedComm(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.Alert.CooldownSeconds = 0
	cfg.HostMonitor.InternalSprayThreshold = 4

	disp, _ := alert.NewDispatcher(cfg.Alert, "test-host")
	defer disp.Close()
	hm := New(cfg.HostMonitor, nil, disp)
	now := time.Now()

	// 4 completely different PIDs named "ssh" each touching 1 distinct internal host must NOT merge into a spray alert.
	hm.EvaluateOutboundConnect("1001", "ssh", "10.0.0.1", 22, now)
	hm.EvaluateOutboundConnect("1002", "ssh", "10.0.0.2", 22, now)
	hm.EvaluateOutboundConnect("1003", "ssh", "10.0.0.3", 22, now)
	hm.EvaluateOutboundConnect("1004", "ssh", "10.0.0.4", 22, now)
	if disp.TotalCount() != 0 {
		t.Fatalf("expected 0 alerts when distinct PIDs each contact 1 host, got %d", disp.TotalCount())
	}

	// Single PID 2001 contacting 4 distinct internal hosts MUST alert.
	hm.EvaluateOutboundConnect("2001", "ssh", "10.0.0.1", 22, now)
	hm.EvaluateOutboundConnect("2001", "ssh", "10.0.0.2", 22, now)
	hm.EvaluateOutboundConnect("2001", "ssh", "10.0.0.3", 22, now)
	hm.EvaluateOutboundConnect("2001", "ssh", "10.0.0.4", 22, now)
	if disp.TotalCount() != 1 {
		t.Fatalf("expected 1 HOST-17 alert for single PID spraying 4 hosts, got %d", disp.TotalCount())
	}
}

func TestIntegrityDetectsDeletionAndRetainsDigestOnUnreadableFile(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.Alert.CooldownSeconds = 0
	cfg.Alert.MinSeverity = "P2"

	disp, _ := alert.NewDispatcher(cfg.Alert, "test-host")
	defer disp.Close()
	hm := New(cfg.HostMonitor, nil, disp)

	dir := t.TempDir()
	f1 := filepath.Join(dir, "a.conf")
	f2 := filepath.Join(dir, "b.conf")
	_ = os.WriteFile(f1, []byte("initial-a"), 0644)
	_ = os.WriteFile(f2, []byte("initial-b"), 0644)

	globs := []string{filepath.Join(dir, "*.conf")}
	hm.ScanSystemPersistenceFIM(globs)
	hm.markIntegrityInitialized()
	if disp.TotalCount() != 0 {
		t.Fatalf("expected 0 alerts on baseline, got %d", disp.TotalCount())
	}

	// Confirm deletion of f1 triggers deletion alert.
	_ = os.Remove(f1)
	hm.ScanSystemPersistenceFIM(globs)
	if disp.TotalCount() != 1 {
		t.Fatalf("expected 1 deletion alert for removed file, got %d", disp.TotalCount())
	}

	// Make f2 temporarily unreadable (chmod 000): must NOT fire deletion alert and must retain digest.
	if os.Geteuid() != 0 {
		_ = os.Chmod(f2, 0000)
		defer os.Chmod(f2, 0644)
		hm.ScanSystemPersistenceFIM(globs)
		if disp.TotalCount() != 1 {
			t.Fatalf("expected no false deletion alert on unreadable file, got %d total", disp.TotalCount())
		}
		if hm.UnreadableFilesCount() == 0 {
			t.Fatalf("expected unreadable coverage counter to increment")
		}
		// Restore readability without modifying content: must NOT fire false creation/modification alert!
		_ = os.Chmod(f2, 0644)
		hm.ScanSystemPersistenceFIM(globs)
		if disp.TotalCount() != 1 {
			t.Fatalf("expected no false recreation alert after readability restored, got %d total", disp.TotalCount())
		}
	}
}
