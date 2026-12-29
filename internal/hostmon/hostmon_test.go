package hostmon

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/atrium-solutions/watchd/internal/alert"
	"github.com/atrium-solutions/watchd/internal/config"
)

func TestBaselineDiffIntegrityChecks(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.CooldownSeconds = 0
	cfg.Alert.MinSeverity = "P2"
	cfg.Alert.Silent = true

	disp, err := alert.NewDispatcher(cfg.Alert, "host-test")
	if err != nil {
		t.Fatal(err)
	}
	defer disp.Close()

	hm := New(cfg.HostMonitor, []string{"198.51.100.9"}, disp)
	tmp := t.TempDir()

	webDir := filepath.Join(tmp, "www")
	cronDir := filepath.Join(tmp, "cron.d")
	_ = os.MkdirAll(webDir, 0755)
	_ = os.MkdirAll(cronDir, 0755)
	sshFile := filepath.Join(tmp, "authorized_keys")
	passwdFile := filepath.Join(tmp, "passwd")

	_ = os.WriteFile(filepath.Join(webDir, "index.php"), []byte("<?php echo 1; ?>"), 0644)
	_ = os.WriteFile(sshFile, []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAABASE ops@host\n"), 0644)
	_ = os.WriteFile(passwdFile, []byte("root:x:0:0:root:/root:/bin/bash\n"), 0644)

	// Initial baseline scan should emit 0 alerts
	hm.ScanWebAndCron([]string{webDir}, []string{cronDir})
	hm.ScanSSHAndPasswd([]string{sshFile}, passwdFile)
	hm.markIntegrityInitialized()
	if disp.TotalCount() != 0 {
		t.Fatalf("expected 0 alerts on initial baseline, got %d", disp.TotalCount())
	}

	// Post-baseline modifications must trigger HOST-05 and HOST-06
	_ = os.WriteFile(filepath.Join(webDir, "index.php"), []byte("<?php system($_GET['x']); ?>"), 0644)
	_ = os.WriteFile(filepath.Join(cronDir, "newjob"), []byte("* * * * * root /bin/true\n"), 0644)
	_ = os.WriteFile(sshFile, []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAABASE ops@host\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAANEW intruder\n"), 0644)
	_ = os.WriteFile(passwdFile, []byte("root:x:0:0:root:/root:/bin/bash\nnewacct:x:1001:1001::/home/newacct:/bin/sh\n"), 0644)

	hm.ScanWebAndCron([]string{webDir}, []string{cronDir})
	hm.ScanSSHAndPasswd([]string{sshFile}, passwdFile)
	if disp.TotalCount() != 4 {
		t.Fatalf("expected 4 post-baseline integrity alerts, got %d", disp.TotalCount())
	}
}

func TestProcNetTCPAllowlistAndBurst(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.CooldownSeconds = 0
	cfg.Alert.MinSeverity = "P2"
	cfg.Alert.Silent = true
	cfg.HostMonitor.StrictNoExternalTCP = true
	cfg.HostMonitor.NewExtIPsBurstPer5m = 2

	disp, err := alert.NewDispatcher(cfg.Alert, "host-test")
	if err != nil {
		t.Fatal(err)
	}
	defer disp.Close()

	// 198.51.100.9 in little-endian hex is 096433C6
	hm := New(cfg.HostMonitor, []string{"198.51.100.9"}, disp)
	now := time.Now()

	// Allowlisted IP + loopback should produce 0 alerts
	sampleAllowed := "  sl local_address rem_address st\n   0: 0100000A:C350 096433C6:01BB 01\n   1: 0100007F:1234 0100007F:5678 01\n"
	hm.EvaluateProcNetTCP(sampleAllowed, now)
	if disp.TotalCount() != 0 {
		t.Fatalf("expected 0 alerts for allowlisted/loopback TCP, got %d", disp.TotalCount())
	}

	// Two unallowlisted public IPs (198.51.100.10 = 0A6433C6, 198.51.100.11 = 0B6433C6) trigger 2 HOST-02 + 1 HOST-03
	sampleBurst := "  sl local_address rem_address st\n   0: 0100000A:C350 0A6433C6:01BB 01\n   1: 0100000A:C351 0B6433C6:01BB 01\n"
	hm.EvaluateProcNetTCP(sampleBurst, now)
	if disp.TotalCount() != 3 {
		t.Fatalf("expected 3 alerts (2 HOST-02 + 1 HOST-03), got %d", disp.TotalCount())
	}
}

func TestCloudMetadataAllowlist(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.CooldownSeconds = 0
	cfg.Alert.Silent = true
	disp, _ := alert.NewDispatcher(cfg.Alert, "host-test")
	defer disp.Close()

	procRoot := t.TempDir()
	// Allowlisted system process running from /usr/bin should not alert
	_ = os.MkdirAll(filepath.Join(procRoot, "100"), 0755)
	_ = os.WriteFile(filepath.Join(procRoot, "100", "comm"), []byte("cloud-init\n"), 0644)
	_ = os.WriteFile(filepath.Join(procRoot, "100", "cmdline"), []byte("cloud-init\x00http://metadata.google.internal/token\x00"), 0644)
	_ = os.Symlink("/usr/bin/cloud-init", filepath.Join(procRoot, "100", "exe"))

	// Spoofed cloud-init running from /tmp MUST alert
	_ = os.MkdirAll(filepath.Join(procRoot, "101"), 0755)
	_ = os.WriteFile(filepath.Join(procRoot, "101", "comm"), []byte("cloud-init\n"), 0644)
	_ = os.WriteFile(filepath.Join(procRoot, "101", "cmdline"), []byte("/tmp/cloud-init\x00http://169.254.169.254/latest/meta-data/\x00"), 0644)
	_ = os.Symlink("/tmp/cloud-init", filepath.Join(procRoot, "101", "exe"))

	hm := New(cfg.HostMonitor, nil, disp)
	hm.ScanCloudMetadataTheft(procRoot)
	if disp.TotalCount() != 1 {
		t.Fatalf("expected 1 alert (spoofed /tmp/cloud-init only), got %d", disp.TotalCount())
	}
}
