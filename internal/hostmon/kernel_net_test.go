package hostmon

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/atrium-solutions/watchd/internal/alert"
	"github.com/atrium-solutions/watchd/internal/config"
)

func TestKernelNetForwardingAndNATSpoofing(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.CooldownSeconds = 0
	cfg.Alert.MinSeverity = "P2"
	cfg.Alert.Silent = true

	disp, err := alert.NewDispatcher(cfg.Alert, "host-test")
	if err != nil {
		t.Fatal(err)
	}
	defer disp.Close()

	hm := New(cfg.HostMonitor, nil, disp)
	procRoot := t.TempDir()

	ipFwd := filepath.Join(procRoot, "sys", "net", "ipv4", "ip_forward")
	rpAll := filepath.Join(procRoot, "sys", "net", "ipv4", "conf", "all", "rp_filter")
	corePat := filepath.Join(procRoot, "sys", "kernel", "core_pattern")
	unprivBPF := filepath.Join(procRoot, "sys", "kernel", "unprivileged_bpf_disabled")
	_ = os.MkdirAll(filepath.Dir(ipFwd), 0755)
	_ = os.MkdirAll(filepath.Dir(rpAll), 0755)
	_ = os.MkdirAll(filepath.Dir(corePat), 0755)
	_ = os.WriteFile(ipFwd, []byte("0\n"), 0644)
	_ = os.WriteFile(rpAll, []byte("1\n"), 0644)
	_ = os.WriteFile(corePat, []byte("core\n"), 0644)
	_ = os.WriteFile(unprivBPF, []byte("2\n"), 0644)

	// Baseline scan must emit 0 alerts
	hm.ScanKernelNetForwarding(procRoot)
	hm.markIntegrityInitialized()
	if disp.TotalCount() != 0 {
		t.Fatalf("expected 0 alerts on clean baseline, got %d", disp.TotalCount())
	}

	// Runtime kernel flips: ip_forward 0 -> 1, rp_filter 1 -> 0, core_pattern tamper, unprivileged_bpf_disabled -> 0
	_ = os.WriteFile(ipFwd, []byte("1\n"), 0644)
	_ = os.WriteFile(rpAll, []byte("0\n"), 0644)
	_ = os.WriteFile(corePat, []byte("|/tmp/escape.sh\n"), 0644)
	_ = os.WriteFile(unprivBPF, []byte("0\n"), 0644)

	// Plus runtime sysctl and iptables NAT commands
	p1 := filepath.Join(procRoot, "501")
	p2 := filepath.Join(procRoot, "502")
	_ = os.MkdirAll(p1, 0755)
	_ = os.MkdirAll(p2, 0755)
	_ = os.WriteFile(filepath.Join(p1, "comm"), []byte("sysctl\n"), 0644)
	_ = os.WriteFile(filepath.Join(p1, "cmdline"), []byte("sysctl\x00-w\x00net.ipv4.ip_forward=1\x00"), 0644)
	_ = os.WriteFile(filepath.Join(p2, "comm"), []byte("iptables\n"), 0644)
	_ = os.WriteFile(filepath.Join(p2, "cmdline"), []byte("iptables\x00-t\x00nat\x00-A\x00POSTROUTING\x00-j\x00MASQUERADE\x00"), 0644)

	hm.ScanKernelNetForwarding(procRoot)
	if got := disp.TotalCount(); got != 6 {
		t.Fatalf("expected 6 HOST-22/HOST-31 alerts, got %d", got)
	}
}

func TestKernelIPForwardAlreadyEnabledAtBootNoFP(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.CooldownSeconds = 0
	cfg.Alert.Silent = true
	disp, _ := alert.NewDispatcher(cfg.Alert, "docker-host")
	defer disp.Close()

	hm := New(cfg.HostMonitor, nil, disp)
	procRoot := t.TempDir()
	ipFwd := filepath.Join(procRoot, "sys", "net", "ipv4", "ip_forward")
	_ = os.MkdirAll(filepath.Dir(ipFwd), 0755)
	_ = os.WriteFile(ipFwd, []byte("1\n"), 0644)

	hm.ScanKernelNetForwarding(procRoot)
	hm.markIntegrityInitialized()
	hm.ScanKernelNetForwarding(procRoot)

	if disp.TotalCount() != 0 {
		t.Fatalf("expected 0 alerts on host booted with ip_forward=1, got %d", disp.TotalCount())
	}
}
