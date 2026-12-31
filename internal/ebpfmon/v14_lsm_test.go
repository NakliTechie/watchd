package ebpfmon

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/atrium-solutions/watchd/internal/alert"
	"github.com/atrium-solutions/watchd/internal/config"
	"github.com/atrium-solutions/watchd/internal/hostmon"
)

func TestV14BPFLSMAndCgroupIOCSpecAndDispatch(t *testing.T) {
	spec, err := LoadSpec()
	if err != nil {
		t.Fatalf("LoadSpec failed: %v", err)
	}
	for _, prog := range []string{
		"handle_execve", "handle_connect", "handle_finit_module",
		"handle_bpf", "handle_ptrace", "handle_socket",
		"handle_cgroup_egress", "handle_lsm_ptrace", "handle_lsm_file_open", "handle_lsm_socket_connect",
	} {
		if spec.Programs[prog] == nil {
			t.Fatalf("embedded eBPF object missing program %q", prog)
		}
	}
	for _, m := range []string{"events", "ioc_ipv4", "ringbuf_drops"} {
		if spec.Maps[m] == nil {
			t.Fatalf("embedded eBPF object missing map %q", m)
		}
	}

	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.Alert.CooldownSeconds = 0
	cfg.Alert.MinSeverity = "P2"
	disp, err := alert.NewDispatcher(cfg.Alert, "ebpf-v14-test")
	if err != nil {
		t.Fatal(err)
	}
	defer disp.Close()
	hm := hostmon.New(cfg.HostMonitor, nil, disp)

	// Dispatch EVENT_IOC_EGRESS (kind=7) -> HOST-36
	rawIOC := make([]byte, simpleEventSize)
	binary.LittleEndian.PutUint32(rawIOC[0:4], EventKindIOCEgress)
	binary.LittleEndian.PutUint32(rawIOC[4:8], 9991)
	ip4 := net.ParseIP("203.0.113.88").To4()
	binary.LittleEndian.PutUint32(rawIOC[12:16], binary.LittleEndian.Uint32(ip4))
	binary.LittleEndian.PutUint32(rawIOC[16:20], 6) // TCP
	copy(rawIOC[20:], "curl")
	if err := DispatchRecord(hm, rawIOC, time.Now()); err != nil {
		t.Fatalf("DispatchRecord IOCEgress: %v", err)
	}

	// Dispatch EVENT_LSM_PTRACE (kind=8) -> HOST-27
	rawLSM := make([]byte, simpleEventSize)
	binary.LittleEndian.PutUint32(rawLSM[0:4], EventKindLSMPtrace)
	binary.LittleEndian.PutUint32(rawLSM[4:8], 9992)
	copy(rawLSM[20:], "injector")
	if err := DispatchRecord(hm, rawLSM, time.Now()); err != nil {
		t.Fatalf("DispatchRecord LSMPtrace: %v", err)
	}

	if got := disp.TotalCount(); got != 2 {
		t.Fatalf("expected 2 alerts (HOST-36 + HOST-27 LSM), got %d", got)
	}
}
