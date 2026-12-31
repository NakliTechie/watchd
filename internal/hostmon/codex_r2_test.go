package hostmon

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/atrium-solutions/watchd/internal/alert"
	"github.com/atrium-solutions/watchd/internal/config"
)

type r2CaptureSink struct {
	mu     sync.Mutex
	events []alert.Event
}

func (s *r2CaptureSink) Name() string { return "capture" }
func (s *r2CaptureSink) Send(_ context.Context, ev alert.Event) error {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
	return nil
}

func TestLSMFileOpenUsesHOST37NotConfirmedHOST28(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.Alert.CooldownSeconds = 0
	cfg.Alert.MinSeverity = "P2"
	disp, _ := alert.NewDispatcher(cfg.Alert, "test-host")
	cap := &r2CaptureSink{}
	disp.RegisterSink(cap)

	hm := New(cfg.HostMonitor, nil, disp)
	hm.EvaluateKernelEvent(9, "1234", "nmap", 0, 0)
	disp.Close()

	if len(cap.events) != 1 {
		t.Fatalf("expected 1 alert for lsm_file_open, got %d", len(cap.events))
	}
	ev := cap.events[0]
	if ev.RuleID != "HOST-37" {
		t.Fatalf("expected RuleID=HOST-37 (not HOST-28), got %q", ev.RuleID)
	}
	if ev.Verdict != "SUSPICIOUS_VERIFY" || ev.EvidenceClass != "HEURISTIC" {
		t.Fatalf("expected SUSPICIOUS_VERIFY/HEURISTIC for weak file_open telemetry, got verdict=%q class=%q", ev.Verdict, ev.EvidenceClass)
	}
}

func TestEBPFExecCarriesAttemptedOutcome(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.Alert.CooldownSeconds = 0
	cfg.Alert.MinSeverity = "P2"
	disp, _ := alert.NewDispatcher(cfg.Alert, "test-host")
	cap := &r2CaptureSink{}
	disp.RegisterSink(cap)

	hm := New(cfg.HostMonitor, nil, disp)
	hm.DispatchEBPFExec("4242", "setcap", "bash", "/sbin/setcap", "setcap cap_setuid+ep /tmp/p")
	disp.Close()

	if len(cap.events) == 0 {
		t.Fatalf("expected HOST-33 alert from eBPF setcap execve")
	}
	for _, ev := range cap.events {
		if ev.Outcome != "attempted" {
			t.Fatalf("expected Outcome=attempted for eBPF sys_enter_execve alert %s, got %q", ev.RuleID, ev.Outcome)
		}
	}
}

func TestHostMonitorFeatureSwitchParity(t *testing.T) {
	// Only WatchCloudMetadata enabled: IMDS should alert, sshd public tunnel (HOST-16) must NOT alert!
	cfg := config.Default()
	cfg.Alert.Silent = true
	cfg.Alert.CooldownSeconds = 0
	cfg.Alert.MinSeverity = "P2"
	cfg.HostMonitor = config.HostMonitorCfg{
		Enabled:            true,
		WatchCloudMetadata: true,
	}
	disp, _ := alert.NewDispatcher(cfg.Alert, "test-host")
	cap := &r2CaptureSink{}
	disp.RegisterSink(cap)

	hm := New(cfg.HostMonitor, nil, disp)
	now := time.Now()
	hm.DispatchEBPFConnect("100", "sshd", "203.0.113.5", 443, now)
	hm.DispatchEBPFConnect("101", "curl", "169.254.169.254", 80, now)
	// Also test WatchLocalLLMServers=true with WatchAgenticProcs=false does not trigger V12 exec rules.
	cfg2 := config.HostMonitorCfg{Enabled: true, WatchLocalLLMServers: true}
	hm2 := New(cfg2, nil, disp)
	hm2.DispatchEBPFExec("102", "setcap", "bash", "/sbin/setcap", "setcap cap_setuid+ep /tmp/p")
	disp.Close()

	if len(cap.events) != 1 || cap.events[0].RuleID != "HOST-30" {
		t.Fatalf("expected only HOST-30 (WatchCloudMetadata) and no unrelated detectors, got %+v", cap.events)
	}
}
