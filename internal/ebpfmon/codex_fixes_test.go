package ebpfmon

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/atrium-solutions/watchd/internal/alert"
	"github.com/atrium-solutions/watchd/internal/config"
	"github.com/atrium-solutions/watchd/internal/hostmon"
)

type fakeIOCMap struct {
	data map[uint32]uint8
}

func (f *fakeIOCMap) Put(key, value any) error {
	f.data[*key.(*uint32)] = *value.(*uint8)
	return nil
}

func (f *fakeIOCMap) Delete(key any) error {
	delete(f.data, *key.(*uint32))
	return nil
}

func (f *fakeIOCMap) Keys() ([]uint32, error) {
	out := make([]uint32, 0, len(f.data))
	for k := range f.data {
		out = append(out, k)
	}
	return out, nil
}

func TestSyncIOCIPv4MapReconcilesAddsAndRemovals(t *testing.T) {
	m := &fakeIOCMap{data: make(map[uint32]uint8)}
	stats, err := SyncIOCIPv4MapWithStats(m, []string{"203.0.113.1", "198.51.100.2", "not-an-ip", "2001:db8::1"})
	if err != nil {
		t.Fatalf("unexpected sync error: %v", err)
	}
	if stats.Expected != 2 || stats.Installed != 2 || stats.Rejected != 2 || stats.Removed != 0 {
		t.Fatalf("unexpected initial sync stats: %+v", stats)
	}

	// Reload removing 203.0.113.1 and adding 192.0.2.9
	stats2, err := SyncIOCIPv4MapWithStats(m, []string{"198.51.100.2", "192.0.2.9"})
	if err != nil {
		t.Fatalf("unexpected reload sync error: %v", err)
	}
	if stats2.Expected != 2 || stats2.Installed != 2 || stats2.Removed != 1 {
		t.Fatalf("unexpected reload sync stats: %+v", stats2)
	}
	if len(m.data) != 2 {
		t.Fatalf("expected 2 keys in map after reconciliation, got %d", len(m.data))
	}
}

func TestEBPFExecResolvesParentForOffensiveChildAndHonorsFeatureToggles(t *testing.T) {
	procRoot := t.TempDir()
	// Parent PID 500 = claude; Child PID 501 = nmap
	_ = os.MkdirAll(filepath.Join(procRoot, "500"), 0755)
	_ = os.WriteFile(filepath.Join(procRoot, "500", "comm"), []byte("claude\n"), 0644)
	_ = os.MkdirAll(filepath.Join(procRoot, "501"), 0755)
	_ = os.WriteFile(filepath.Join(procRoot, "501", "stat"), []byte("501 (nmap) R 500 500 500 0 -1 0 0 0 0 0 0 0 0 0 0 0 0 0 12345\n"), 0644)

	rawExec := make([]byte, execEventSize)
	binary.LittleEndian.PutUint32(rawExec[0:4], EventKindExec)
	binary.LittleEndian.PutUint32(rawExec[4:8], 501)
	binary.LittleEndian.PutUint32(rawExec[12:16], 1)
	copy(rawExec[16:], "nmap")
	copy(rawExec[16+commLen:], "/usr/bin/nmap")
	copy(rawExec[16+commLen+pathLen:], "nmap -sS 10.0.0.0/24")

	// With WatchAgenticProcs enabled, HOST-34 must fire via eBPF exec dispatch.
	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.Alert.CooldownSeconds = 0
	disp, _ := alert.NewDispatcher(cfg.Alert, "test-host")
	defer disp.Close()
	hm := hostmon.New(cfg.HostMonitor, nil, disp)
	if err := DispatchRecordWithProcRoot(hm, procRoot, rawExec, time.Now()); err != nil {
		t.Fatal(err)
	}
	if disp.TotalCount() != 1 {
		t.Fatalf("expected HOST-34 alert for claude->nmap via eBPF, got %d", disp.TotalCount())
	}

	// With WatchAgenticProcs AND WatchLocalLLMServers disabled, eBPF dispatch must NOT fire agentic/v12 alerts.
	cfgOff := config.Default()
	cfgOff.Alert.Silent = true
	cfgOff.Alert.CooldownSeconds = 0
	cfgOff.HostMonitor.WatchAgenticProcs = false
	cfgOff.HostMonitor.WatchLocalLLMServers = false
	dispOff, _ := alert.NewDispatcher(cfgOff.Alert, "test-host")
	defer dispOff.Close()
	hmOff := hostmon.New(cfgOff.HostMonitor, nil, dispOff)
	if err := DispatchRecordWithProcRoot(hmOff, procRoot, rawExec, time.Now()); err != nil {
		t.Fatal(err)
	}
	if dispOff.TotalCount() != 0 {
		t.Fatalf("expected 0 alerts when WatchAgenticProcs & WatchLocalLLMServers are disabled, got %d", dispOff.TotalCount())
	}
}

func TestDecodeNewBPFLSMHooksAndHealthRegistry(t *testing.T) {
	rawOpen := make([]byte, simpleEventSize)
	binary.LittleEndian.PutUint32(rawOpen[0:4], EventKindLSMFileOpen)
	binary.LittleEndian.PutUint32(rawOpen[4:8], 4242)
	copy(rawOpen[20:], "nmap")
	rec, err := DecodeRecord(rawOpen)
	if err != nil {
		t.Fatalf("DecodeRecord LSMFileOpen: %v", err)
	}
	if ev, ok := rec.(*SimpleEvent); !ok || ev.Kind != EventKindLSMFileOpen || ev.Comm != "nmap" {
		t.Fatalf("unexpected LSMFileOpen event: %+v", rec)
	}

	rawConn := make([]byte, simpleEventSize)
	binary.LittleEndian.PutUint32(rawConn[0:4], EventKindLSMSocketConnect)
	binary.LittleEndian.PutUint32(rawConn[4:8], 4243)
	ip4 := net.ParseIP("169.254.169.254").To4()
	binary.LittleEndian.PutUint32(rawConn[12:16], binary.LittleEndian.Uint32(ip4))
	binary.LittleEndian.PutUint32(rawConn[16:20], 80)
	copy(rawConn[20:], "curl")

	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.Alert.CooldownSeconds = 0
	disp, _ := alert.NewDispatcher(cfg.Alert, "test-host")
	defer disp.Close()
	hm := hostmon.New(cfg.HostMonitor, nil, disp)
	if err := DispatchRecord(hm, rawConn, time.Now()); err != nil {
		t.Fatalf("DispatchRecord LSMSocketConnect: %v", err)
	}
	if disp.TotalCount() != 1 {
		t.Fatalf("expected HOST-30 alert from lsm/socket_connect to IMDS, got %d", disp.TotalCount())
	}

	hr := NewHealthRegistry(true)
	hr.RecordAttach("handle_execve", nil)
	hr.SetRingbufDrops(7)
	hr.RecordDecodeError(os.ErrInvalid)
	snap := hr.Snapshot()
	if len(snap.AttachedPrograms) != 1 || snap.RingbufDrops != 7 || snap.DecodeErrors != 1 {
		t.Fatalf("unexpected health snapshot: %+v", snap)
	}
}
