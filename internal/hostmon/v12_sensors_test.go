package hostmon

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/atrium-solutions/watchd/internal/alert"
	"github.com/atrium-solutions/watchd/internal/config"
)

func TestV12HostSensors(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.CooldownSeconds = 0
	cfg.Alert.MinSeverity = "P2"
	cfg.Alert.Silent = true

	disp, err := alert.NewDispatcher(cfg.Alert, "v12-test")
	if err != nil {
		t.Fatal(err)
	}
	defer disp.Close()

	hm := New(cfg.HostMonitor, nil, disp)
	procRoot := t.TempDir()

	// Parent nginx (pid 100) -> child bash (pid 101) => HOST-24
	_ = os.MkdirAll(filepath.Join(procRoot, "100"), 0755)
	_ = os.WriteFile(filepath.Join(procRoot, "100", "comm"), []byte("nginx\n"), 0644)
	_ = os.WriteFile(filepath.Join(procRoot, "100", "cmdline"), []byte("nginx: worker\x00"), 0644)

	_ = os.MkdirAll(filepath.Join(procRoot, "101"), 0755)
	_ = os.WriteFile(filepath.Join(procRoot, "101", "comm"), []byte("bash\n"), 0644)
	_ = os.WriteFile(filepath.Join(procRoot, "101", "cmdline"), []byte("bash\x00-i\x00"), 0644)
	_ = os.WriteFile(filepath.Join(procRoot, "101", "stat"), []byte("101 (bash) S 100 100 100 0 -1"), 0644)

	// Deleted binary (pid 102) => HOST-29
	_ = os.MkdirAll(filepath.Join(procRoot, "102"), 0755)
	_ = os.WriteFile(filepath.Join(procRoot, "102", "comm"), []byte("implant\n"), 0644)
	_ = os.WriteFile(filepath.Join(procRoot, "102", "cmdline"), []byte("/usr/sbin/auditd\x00"), 0644)
	_ = os.Symlink("/tmp/implant (deleted)", filepath.Join(procRoot, "102", "exe"))

	// Fileless memfd + container escape + log clear + insmod + hidden ELF (HOST-32) + setcap (HOST-33)
	hm.EvaluateV12ExecProcess("201", "elf", "", "memfd:payload", "memfd:payload")
	hm.EvaluateV12ExecProcess("202", "sh", "", "/bin/sh", "nsenter -t 1 -m -u -n -i sh")
	hm.EvaluateV12ExecProcess("203", "sh", "", "/bin/sh", "truncate -s 0 /var/log/auth.log")
	hm.EvaluateV12ExecProcess("204", "insmod", "", "/sbin/insmod", "insmod /tmp/rootkit.ko")
	hm.EvaluateV12ExecProcess("205", ".kworker", "", "/tmp/.kworker", "/tmp/.kworker")
	hm.EvaluateV12ExecProcess("206", "setcap", "", "/sbin/setcap", "setcap cap_setuid+ep /tmp/py")

	// Kernel events: finit_module (HOST-25), BPF_PROG_LOAD (HOST-26), ptrace (HOST-27), AF_PACKET (HOST-26)
	hm.EvaluateKernelEvent(3, "301", "loader", 0, 0)
	hm.EvaluateKernelEvent(4, "302", "evil-ebpf", 5, 0)
	hm.EvaluateKernelEvent(4, "303", "watchd", 5, 0) // allowlisted: must NOT alert
	hm.EvaluateKernelEvent(5, "304", "injector", 16, 100)
	hm.EvaluateKernelEvent(5, "305", "gdb", 16, 100) // allowlisted debugger: must NOT alert
	hm.EvaluateKernelEvent(6, "306", "bpfdoor", 17, 3)

	// Kernel-level IMDS connect (HOST-30)
	hm.EvaluateOutboundConnect("307", "python3", "169.254.169.254", 80, time.Now())
	hm.EvaluateOutboundConnect("308", "cloud-init", "169.254.169.254", 80, time.Now()) // allowlisted: must NOT alert

	// /proc snapshot sweep for HOST-24 + deleted binary HOST-29
	snap := snapshotProcs(procRoot)
	hm.ScanV12ProcsSnap(procRoot, snap)

	// System persistence FIM (HOST-28): non-empty ld.so.preload + modified sudoers
	fimDir := t.TempDir()
	preload := filepath.Join(fimDir, "ld.so.preload")
	sudoers := filepath.Join(fimDir, "sudoers")
	_ = os.WriteFile(sudoers, []byte("root ALL=(ALL:ALL) ALL\n"), 0600)
	hm.ScanSystemPersistenceFIM([]string{preload, sudoers})
	hm.markIntegrityInitialized()
	_ = os.WriteFile(preload, []byte("/lib/evil.so\n"), 0644)
	_ = os.WriteFile(sudoers, []byte("root ALL=(ALL:ALL) ALL\nattacker ALL=(ALL) NOPASSWD:ALL\n"), 0600)
	hm.ScanSystemPersistenceFIM([]string{preload, sudoers})

	// Expect: 6 exec (201..206) + 4 kernel (301,302,304,306) + 1 IMDS (307) + 2 snap (101,102) + 2 FIM (preload,sudoers) = 15
	if got := disp.TotalCount(); got != 15 {
		t.Fatalf("expected 15 v1.2/v1.3 alerts, got %d", got)
	}
}
