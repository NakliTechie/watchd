package hostmon

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/atrium-solutions/watchd/internal/alert"
)

var (
	reSysctlForwardSpoof = regexp.MustCompile(`(?i)\bsysctl\b[^\n]*(?:net\.ipv4\.ip_forward\s*=\s*1|net\.ipv4\.conf\.[^=\s]+\.rp_filter\s*=\s*0)`)
	reSysctlKernelTamper = regexp.MustCompile(`(?i)\bsysctl\b[^\n]*(?:kernel\.core_pattern\s*=|kernel\.unprivileged_bpf_disabled\s*=\s*0)`)
	reIPTablesNAT        = regexp.MustCompile(`(?i)\biptables(?:-legacy|-nft)?\b[^\n]*-t\s+nat\b[^\n]*(?:MASQUERADE|SNAT|DNAT|REDIRECT)`)
	reNFTNat             = regexp.MustCompile(`(?i)\bnft\b[^\n]*\b(?:masquerade|snat|dnat)\b`)
)

// ScanKernelNetForwarding implements HOST-22: detects runtime kernel IP forwarding activation
// (/proc/sys/net/ipv4/ip_forward 0 -> 1), rp_filter disabling (1/2 -> 0), and live sysctl/iptables/nft NAT spoofing commands.
func (m *Monitor) ScanKernelNetForwarding(procRoot string) {
	m.scanKernelNetForwardingSnap(procRoot, snapshotProcs(procRoot))
}

func (m *Monitor) scanKernelNetForwardingSnap(procRoot string, snap []procEntry) {
	// 1. Live /proc/sys/net/ipv4 baseline diff (avoids false positives on hosts booted as routers/Docker hosts)
	ipFwdPath := filepath.Join(procRoot, "sys", "net", "ipv4", "ip_forward")
	ipFwdVal := ""
	if b, err := os.ReadFile(ipFwdPath); err == nil {
		ipFwdVal = strings.TrimSpace(string(b))
	}

	rpTargets := []string{
		filepath.Join(procRoot, "sys", "net", "ipv4", "conf", "all", "rp_filter"),
		filepath.Join(procRoot, "sys", "net", "ipv4", "conf", "default", "rp_filter"),
	}
	curRP := make(map[string]string, len(rpTargets))
	for _, p := range rpTargets {
		if b, err := os.ReadFile(p); err == nil {
			curRP[p] = strings.TrimSpace(string(b))
		}
	}
	corePatPath := filepath.Join(procRoot, "sys", "kernel", "core_pattern")
	corePatVal := ""
	if b, err := os.ReadFile(corePatPath); err == nil {
		corePatVal = strings.TrimSpace(string(b))
	}
	unprivBPFPath := filepath.Join(procRoot, "sys", "kernel", "unprivileged_bpf_disabled")
	unprivBPFVal := ""
	if b, err := os.ReadFile(unprivBPFPath); err == nil {
		unprivBPFVal = strings.TrimSpace(string(b))
	}

	m.mu.Lock()
	if m.integ == nil {
		m.integ = newIntegrityState()
	}
	initialized := m.integ.initialized
	prevFwd := m.integ.ipForwardVal
	if ipFwdVal != "" {
		if initialized && prevFwd == "0" && ipFwdVal == "1" {
			m.disp.Emit(alert.Event{
				RuleID:   "HOST-22",
				Severity: "P0",
				Title:    "Kernel IP Forwarding Enabled at Runtime (ip_forward: 0 -> 1)",
				Details:  fmt.Sprintf("path=%s changed from 0 to 1 (possible lateral pivot / NAT spoofing)", ipFwdPath),
				DedupKey: "kern-ip-forward-1",
				Meta:     map[string]string{"asset": "sysctl:net.ipv4.ip_forward"},
			})
		}
		m.integ.ipForwardVal = ipFwdVal
	}
	for p, val := range curRP {
		prev, seen := m.integ.rpFilterVals[p]
		if initialized && seen && prev != "0" && val == "0" {
			m.disp.Emit(alert.Event{
				RuleID:   "HOST-22",
				Severity: "P0",
				Title:    "Kernel Reverse-Path Filtering Disabled at Runtime (rp_filter -> 0)",
				Details:  fmt.Sprintf("path=%s changed from %s to 0 (permits source IP spoofing)", p, prev),
				DedupKey: "kern-rp-filter-0|" + p,
				Meta:     map[string]string{"asset": "sysctl:rp_filter"},
			})
		}
		m.integ.rpFilterVals[p] = val
	}
	if corePatVal != "" {
		if initialized && m.integ.corePatternVal != "" && m.integ.corePatternVal != corePatVal {
			m.disp.Emit(alert.Event{
				RuleID:   "HOST-31",
				Severity: "P0",
				Title:    "Kernel core_pattern Modified at Runtime (Container Escape / Persistence)",
				Details:  fmt.Sprintf("path=%s changed from %q to %q", corePatPath, m.integ.corePatternVal, corePatVal),
				DedupKey: "kern-core-pattern|" + corePatVal,
				Meta:     map[string]string{"asset": "sysctl:kernel.core_pattern"},
			})
		}
		m.integ.corePatternVal = corePatVal
	}
	if unprivBPFVal != "" {
		if initialized && m.integ.unprivBPFVal != "" && m.integ.unprivBPFVal != "0" && unprivBPFVal == "0" {
			m.disp.Emit(alert.Event{
				RuleID:   "HOST-31",
				Severity: "P0",
				Title:    "Unprivileged eBPF Re-Enabled at Runtime (unprivileged_bpf_disabled -> 0)",
				Details:  fmt.Sprintf("path=%s changed from %s to 0", unprivBPFPath, m.integ.unprivBPFVal),
				DedupKey: "kern-unpriv-bpf-0",
				Meta:     map[string]string{"asset": "sysctl:kernel.unprivileged_bpf_disabled"},
			})
		}
		m.integ.unprivBPFVal = unprivBPFVal
	}
	m.mu.Unlock()

	// 2. Live process inspection for sysctl / iptables NAT / nft NAT commands
	for _, p := range snap {
		if p.cmdline == "" {
			continue
		}
		m.EvaluateKernelNetCmd(p.pid, p.comm, p.cmdline)
	}
}

// EvaluateKernelNetCmd evaluates a single process command line for runtime IP forwarding / NAT spoofing (HOST-22).
func (m *Monitor) EvaluateKernelNetCmd(pid, comm, cmdline string) {
	lowComm := strings.ToLower(strings.TrimSpace(comm))
	if reSysctlForwardSpoof.MatchString(cmdline) || reIPTablesNAT.MatchString(cmdline) || reNFTNat.MatchString(cmdline) {
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-22",
			Severity: "P0",
			Outcome:  "attempted",
			Title:    "Runtime IP Forwarding / NAT Spoofing Command Detected",
			Details:  fmt.Sprintf("pid=%s comm=%s invoked kernel forwarding, rp_filter, or NAT rule command", pid, lowComm),
			DedupKey: "kern-nat-cmd|" + lowComm + "|" + pid,
			Meta:     map[string]string{"asset": "proc:" + lowComm, "pid": pid},
		})
	}
	if reSysctlKernelTamper.MatchString(cmdline) {
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-31",
			Severity: "P0",
			Outcome:  "attempted",
			Title:    "Kernel core_pattern or unprivileged_bpf_disabled Tampering Command",
			Details:  fmt.Sprintf("pid=%s comm=%s invoked sysctl for kernel.core_pattern or unprivileged_bpf_disabled", pid, lowComm),
			DedupKey: "kern-sysctl-tamper|" + lowComm + "|" + pid,
			Meta:     map[string]string{"asset": "proc:" + lowComm, "pid": pid},
		})
	}
}
