package hostmon

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/atrium-solutions/watchd/internal/alert"
	"github.com/atrium-solutions/watchd/internal/config"
)

type Monitor struct {
	cfg                  config.HostMonitorCfg
	allowedExt           map[string]bool
	disp                 *alert.Dispatcher
	mu                   sync.Mutex
	lastTxBytes          uint64
	lastPoll             time.Time
	txMBHistory          []float64
	seenExtRecent        map[string]time.Time
	internalAdminTargets map[string]map[string]time.Time
	integ                *IntegrityState
	rogueSSHRe           []*regexp.Regexp
	rogueFileRe          []*regexp.Regexp
	unreadableFiles      atomic.Int64
	unknownDirConns      atomic.Int64
}

func New(cfg config.HostMonitorCfg, allowedExtIPs []string, disp *alert.Dispatcher) *Monitor {
	allow := make(map[string]bool, len(allowedExtIPs))
	for _, ip := range allowedExtIPs {
		allow[strings.TrimSpace(ip)] = true
	}
	m := &Monitor{
		cfg:                  cfg,
		allowedExt:           allow,
		disp:                 disp,
		seenExtRecent:        make(map[string]time.Time),
		internalAdminTargets: make(map[string]map[string]time.Time),
		integ:                newIntegrityState(),
	}
	for _, p := range cfg.RogueSSHPatterns {
		if re, err := regexp.Compile(p); err == nil {
			m.rogueSSHRe = append(m.rogueSSHRe, re)
		}
	}
	for _, p := range cfg.RogueFilePatterns {
		if re, err := regexp.Compile(p); err == nil {
			m.rogueFileRe = append(m.rogueFileRe, re)
		}
	}
	return m
}

func (m *Monitor) UnreadableFilesCount() int64 {
	return m.unreadableFiles.Load()
}

func (m *Monitor) UnknownDirConnsCount() int64 {
	return m.unknownDirConns.Load()
}

// DispatchEBPFExec routes a kernel sys_enter_execve event through the same hostmon feature
// toggles used by /proc polling, ensuring config parity between polling and eBPF paths.
// Because sys_enter_execve observes syscall entry (not completion), alerts carry Outcome="attempted".
func (m *Monitor) DispatchEBPFExec(pid, comm, parentComm, filename, cmdline string) {
	if m.cfg.WatchAgenticProcs {
		m.EvaluateAgenticProcessWithOutcome(pid, comm, cmdline, "", "attempted")
		m.EvaluateV12ExecProcessWithOutcome(pid, comm, parentComm, filename, cmdline, "attempted")
	} else if m.cfg.WatchLocalLLMServers {
		m.evaluateLocalLLMOnly(pid, comm, cmdline)
	}
	if m.cfg.WatchCloudExfil {
		m.EvaluateCloudExfilProcess(pid, comm, cmdline, filename, "")
	}
	if m.cfg.WatchKernelNetForwarding {
		m.EvaluateKernelNetCmd(pid, comm, cmdline)
	}
}

// DispatchEBPFConnect routes a kernel sys_enter_connect event through hostmon feature toggles.
// Individual detector switches (WatchCloudMetadata, WatchAgenticProcs) are enforced inside EvaluateOutboundConnectWithOutcome.
func (m *Monitor) DispatchEBPFConnect(pid, comm, remIP string, remPort int, now time.Time) {
	if m.cfg.WatchAgenticProcs || m.cfg.WatchCloudMetadata {
		m.EvaluateOutboundConnectWithOutcome(pid, comm, remIP, remPort, now, "attempted")
	}
}

// DispatchEBPFKernelEvent routes a low-frequency kernel syscall or LSM event through hostmon feature toggles.
func (m *Monitor) DispatchEBPFKernelEvent(kind uint32, pid, comm string, arg0, arg1 uint32, now time.Time) {
	switch kind {
	case 3, 4, 5, 6, 8: // finit_module, bpf, ptrace, raw_socket, lsm_ptrace
		if m.cfg.WatchAgenticProcs || m.cfg.WatchKernelNetForwarding {
			m.EvaluateKernelEvent(kind, pid, comm, arg0, arg1)
		}
	case 9: // lsm_file_open (HOST-37 heuristic telemetry)
		if m.cfg.WatchAgenticProcs || m.cfg.WatchSystemFIM {
			m.EvaluateKernelEvent(kind, pid, comm, arg0, arg1)
		}
	case 7: // cgroup_skb/egress IOC match
		if m.cfg.WatchExternalTCP {
			m.EvaluateKernelEvent(kind, pid, comm, arg0, arg1)
		}
	case 10: // lsm/socket_connect
		if m.cfg.WatchAgenticProcs || m.cfg.WatchCloudMetadata {
			ip := fmt.Sprintf("%d.%d.%d.%d", byte(arg0), byte(arg0>>8), byte(arg0>>16), byte(arg0>>24))
			m.EvaluateOutboundConnectWithOutcome(pid, comm, ip, int(arg1), now, "attempted")
		}
	}
}

func (m *Monitor) Run(ctx context.Context) {
	if !m.cfg.Enabled {
		return
	}
	interval := time.Duration(m.cfg.PollIntervalSeconds) * time.Second
	if interval < 5*time.Second {
		interval = 30 * time.Second
	}
	// Initial baseline sweep for HOST-04..08
	m.runIntegrityChecks()
	m.markIntegrityInitialized()

	tk := time.NewTicker(interval)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			m.pollNetDev(time.Now())
			if m.cfg.WatchExternalTCP {
				m.pollProcNetTCP(time.Now())
			}
			m.runIntegrityChecks()
		}
	}
}

func (m *Monitor) runIntegrityChecks() {
	if m.cfg.WatchMySQLPlugins {
		m.ScanMySQLPlugins(m.cfg.MySQLPluginDirs)
	}
	if m.cfg.WatchWebAndCron {
		m.ScanWebAndCron(m.cfg.WebDirs, m.cfg.CronDirs)
	}
	if m.cfg.WatchSSHAndPasswd {
		m.ScanSSHAndPasswd(m.cfg.SSHKeyGlobs, m.cfg.PasswdPath)
	}
	if m.cfg.WatchMemoryScraping {
		m.ScanProcMemScraping("/proc", m.cfg.ProtectedProcs)
	}
	needProcSnap := m.cfg.WatchCloudMetadata || m.cfg.WatchAgenticProcs || m.cfg.WatchLocalLLMServers || m.cfg.WatchCloudExfil || m.cfg.WatchKernelNetForwarding
	var snap []procEntry
	if needProcSnap {
		snap = snapshotProcs("/proc")
	}
	if m.cfg.WatchCloudMetadata {
		m.scanCloudMetadataSnap("/proc", snap)
	}
	if m.cfg.WatchAgenticProcs {
		m.scanAgenticProcsSnap("/proc", snap)
		m.ScanV12ProcsSnap("/proc", snap)
		m.ScanProcSocketAnomalies("/proc", time.Now())
	} else if m.cfg.WatchLocalLLMServers {
		for _, p := range snap {
			if p.cmdline != "" {
				m.evaluateLocalLLMOnly(p.pid, p.comm, p.cmdline)
			}
		}
	}
	if m.cfg.WatchCloudExfil {
		m.scanCloudExfilProcsSnap("/proc", snap)
		m.ScanCloudCredFiles(m.cfg.CloudCredGlobs)
	}
	if m.cfg.WatchKernelNetForwarding {
		m.scanKernelNetForwardingSnap("/proc", snap)
	}
	if m.cfg.WatchSystemFIM {
		m.ScanSystemPersistenceFIM(m.cfg.SystemFIMGlobs)
	}
}

func (m *Monitor) pollNetDev(now time.Time) {
	b, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return // non-Linux host
	}
	m.EvaluateNetDev(string(b), now)
}

// EvaluateNetDev parses /proc/net/dev content and fires HOST-01 on sustained TX egress spikes.
func (m *Monitor) EvaluateNetDev(content string, now time.Time) {
	ifaceFilter := make(map[string]bool, len(m.cfg.Interfaces))
	for _, i := range m.cfg.Interfaces {
		ifaceFilter[i] = true
	}

	var totalTx uint64
	for _, line := range strings.Split(content, "\n") {
		idx := strings.IndexByte(line, ':')
		if idx == -1 {
			continue
		}
		iface := strings.TrimSpace(line[:idx])
		if iface == "lo" {
			continue
		}
		if len(ifaceFilter) > 0 && !ifaceFilter[iface] {
			continue
		}
		fields := strings.Fields(line[idx+1:])
		if len(fields) >= 9 {
			if tx, err := strconv.ParseUint(fields[8], 10, 64); err == nil {
				totalTx += tx
			}
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.lastPoll.IsZero() && now.After(m.lastPoll) && totalTx >= m.lastTxBytes {
		dt := now.Sub(m.lastPoll).Seconds()
		if dt > 0 {
			mbPerMin := (float64(totalTx-m.lastTxBytes) / (1024 * 1024)) * (60.0 / dt)
			if len(m.txMBHistory) >= 5 {
				avg := mean(m.txMBHistory)
				if mbPerMin >= m.cfg.EgressMinMBPerMin && (avg < 1.0 || mbPerMin >= avg*m.cfg.EgressSpikeMultiplier) {
					m.disp.Emit(alert.Event{
						RuleID:   "HOST-01",
						Severity: "P0",
						Title:    "Host-Level Outbound Data Egress Spike",
						Details:  fmt.Sprintf("Host TX=%.1f MB/min vs rolling avg=%.1f MB/min (floor=%.1f MB/min)", mbPerMin, avg, m.cfg.EgressMinMBPerMin),
						DedupKey: "host_tx_spike",
					})
				}
			}
			m.txMBHistory = append(m.txMBHistory, mbPerMin)
			if len(m.txMBHistory) > 30 {
				m.txMBHistory = m.txMBHistory[len(m.txMBHistory)-30:]
			}
		}
	}
	m.lastTxBytes = totalTx
	m.lastPoll = now
}

func (m *Monitor) pollProcNetTCP(now time.Time) {
	b, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		return // non-Linux host
	}
	m.EvaluateProcNetTCP(string(b), now)
}

// EvaluateProcNetTCP parses Linux /proc/net/tcp for ESTABLISHED (state 01) outbound public IPs.
// It first indexes TCP_LISTEN (state 0A) local ports so inbound connections to local services are
// never misclassified as outbound, and skips non-ephemeral local ports (< 32768) when direction
// cannot be confirmed (recording them as unknown-direction rather than outbound).
func (m *Monitor) EvaluateProcNetTCP(content string, now time.Time) {
	cutoff := now.Add(-5 * time.Minute)
	lines := strings.Split(content, "\n")

	// First pass: collect local listening ports (state 0A = TCP_LISTEN).
	listenPorts := make(map[int]bool)
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) < 4 || f[3] != "0A" {
			continue
		}
		if _, localPort, ok := parseHexAddr(f[1]); ok && localPort > 0 {
			listenPorts[localPort] = true
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	for k, t := range m.seenExtRecent {
		if t.Before(cutoff) {
			delete(m.seenExtRecent, k)
		}
	}

	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) < 4 || f[3] != "01" {
			continue
		}
		_, localPort, okLocal := parseHexAddr(f[1])
		remIP, remPort, okRem := parseHexAddr(f[2])
		if !okLocal || !okRem || isPrivateOrLoopback(remIP) || m.allowedExt[remIP] {
			continue
		}
		// Inbound connection to a local listening socket: not outbound.
		if listenPorts[localPort] {
			continue
		}
		// Without a listening-socket match or kernel connect event, low/registered local ports
		// (< 32768, e.g. 80, 443, 22, 3306, 5432, 8080) have ambiguous/inbound direction.
		if localPort < 32768 {
			m.unknownDirConns.Add(1)
			continue
		}
		m.seenExtRecent[remIP] = now
		if m.cfg.StrictNoExternalTCP {
			m.disp.Emit(alert.Event{
				RuleID:   "HOST-02",
				Severity: "P0",
				Title:    "Unexpected External Outbound TCP Connection",
				Details:  fmt.Sprintf("ESTABLISHED connection from ephemeral local port %d to unallowlisted public IP %s:%d", localPort, remIP, remPort),
				DedupKey: remIP,
				Meta:     map[string]string{"ip": remIP, "direction": "likely_outbound"},
			})
		}
	}

	if m.cfg.NewExtIPsBurstPer5m > 0 && len(m.seenExtRecent) >= m.cfg.NewExtIPsBurstPer5m {
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-03",
			Severity: "P1",
			Title:    "Burst of Distinct External Outbound Connections",
			Details:  fmt.Sprintf("%d distinct external public IPs contacted in the last 5m (threshold %d)", len(m.seenExtRecent), m.cfg.NewExtIPsBurstPer5m),
			DedupKey: "ext_ip_burst",
		})
	}
}

func parseHexAddr(s string) (string, int, bool) {
	parts := strings.Split(s, ":")
	if len(parts) != 2 || len(parts[0]) != 8 {
		return "", 0, false
	}
	b, err := hex.DecodeString(parts[0])
	if err != nil || len(b) != 4 {
		return "", 0, false
	}
	ip := fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
	port, err := strconv.ParseInt(parts[1], 16, 32)
	if err != nil {
		return "", 0, false
	}
	return ip, int(port), true
}

func isPrivateOrLoopback(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return true
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
}

func mean(s []float64) float64 {
	if len(s) == 0 {
		return 0
	}
	var sum float64
	for _, v := range s {
		sum += v
	}
	return sum / float64(len(s))
}
