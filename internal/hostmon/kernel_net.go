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
	reIPTablesNAT        = regexp.MustCompile(`(?i)\biptables(?:-legacy|-nft)?\b[^\n]*-t\s+nat\b[^\n]*(?:MASQUERADE|SNAT|DNAT|REDIRECT)`)
	reNFTNat             = regexp.MustCompile(`(?i)\bnft\b[^\n]*\b(?:masquerade|snat|dnat)\b`)
)

// ScanKernelNetForwarding implements HOST-22: detects runtime kernel IP forwarding activation
// (/proc/sys/net/ipv4/ip_forward 0 -> 1), rp_filter disabling (1/2 -> 0), and live sysctl/iptables/nft NAT spoofing commands.
func (m *Monitor) ScanKernelNetForwarding(procRoot string) {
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
	m.mu.Unlock()

	// 2. Live process inspection for sysctl / iptables NAT / nft NAT commands
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() || !isDigits(e.Name()) {
			continue
		}
		pid := e.Name()
		commB, err := os.ReadFile(filepath.Join(procRoot, pid, "comm"))
		if err != nil {
			continue
		}
		comm := strings.ToLower(strings.TrimSpace(string(commB)))
		if comm == "watchd" {
			continue
		}
		cmdB, err := os.ReadFile(filepath.Join(procRoot, pid, "cmdline"))
		if err != nil || len(cmdB) == 0 {
			continue
		}
		cmdline := strings.TrimSpace(strings.ReplaceAll(string(cmdB), "\x00", " "))
		if reSysctlForwardSpoof.MatchString(cmdline) || reIPTablesNAT.MatchString(cmdline) || reNFTNat.MatchString(cmdline) {
			m.disp.Emit(alert.Event{
				RuleID:   "HOST-22",
				Severity: "P0",
				Title:    "Runtime IP Forwarding / NAT Spoofing Command Detected",
				Details:  fmt.Sprintf("pid=%s comm=%s modified kernel forwarding, rp_filter, or NAT rules", pid, comm),
				DedupKey: "kern-nat-cmd|" + comm + "|" + pid,
				Meta:     map[string]string{"asset": "proc:" + comm, "pid": pid},
			})
		}
	}
}
