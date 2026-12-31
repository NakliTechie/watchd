package hostmon

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/atrium-solutions/watchd/internal/alert"
)

// ShroudCloud empirical Linux / cross-platform agentic-framework detection patterns (HOST-09..17).
var (
	// HOST-09: Numbered intent staging under /tmp, isolation probes, or local AOF MITM/state paths
	reArtexTmpStage    = regexp.MustCompile(`/tmp/(?:i[0-9]{3,7}(?:[/_. ]|$)|(?:artex|artx)[0-9]{3,7}|zz[._-]?i[0-9]{3,7})`)
	reArtexArchExclude = regexp.MustCompile(`^/tmp/i[3-6]86(?:[/_. ]|$)`)
	reArtexAuthKeyCmd  = regexp.MustCompile(`(ARTX[0-9]+-[0-9]{10}|artex-tunnel-[0-9]+| i[0-9]{4,7}["']? *>>)`)
	reAOFRuntimeProbe  = regexp.MustCompile(`(?i)(?:__artex-isolation-probe|traffic/_ca/mitmproxy-ca\.(?:pem|cer)|traffic/_index/index\.sqlite|data/artex\.sqlite)`)

	// HOST-10: edr-lnx-c2-ssh-remote-forward-tmp-key
	reSSHRemoteFwd = regexp.MustCompile(` -[46AaCfGgKkMNnqsTtVvXxYy]*R *[^ -]|RemoteForward`)
	reSSHTmpKey    = regexp.MustCompile(`(-i *|IdentityFile[= ]+)/(tmp|var/tmp|dev/shm)/`)

	// HOST-11: edr-lnx-exec-devtcp-socket (write + descriptor/reverse-shell forms)
	reDevTCPSocket = regexp.MustCompile(`/dev/(tcp|udp)/[^/ ]+/[0-9]+`)

	// HOST-12: edr-lnx-exec-setsid-detach-tmp
	reSetsidDetachTmp = regexp.MustCompile(`(setsid( +-[a-z]+)* +nohup|nohup +setsid( +-[a-z]+)*) +(([^ ]*/)?(python[0-9.]*|bash|sh|perl)( +-[^ ]+)* +)?/(tmp|var/tmp|dev/shm)/`)

	// HOST-14: edr-any-c2-reverse-socks-client-args (renamed chisel / reverse SOCKS client)
	reReverseSocksArgs = regexp.MustCompile(` R:[^ \\]+`)

	// HOST-18: ThreatDefence proc_creation_model_server_started (unauthorized local LLM server)
	reLocalLLMServer = regexp.MustCompile(`(?i)(?:^|[ /\t])(?:ollama\s+serve|llama-server|llamafile|vllm\s+serve|vllm\.entrypoints|text-generation-launcher)(?:\s|$)`)
)

var (
	azureRunCmdPaths = []string{
		"/var/lib/waagent/run-command",
		"/waagent/run-command-handler-runas/",
		"/var/lib/waagent/custom-script/",
	}
	adminPorts = map[int]bool{
		22:   true,
		445:  true,
		3389: true,
		5985: true,
		5986: true,
	}
	sprayToolComms = map[string]bool{
		"ssh":            true,
		"scp":            true,
		"sshpass":        true,
		"nc":             true,
		"nc.openbsd":     true,
		"nc.traditional": true,
		"ncat":           true,
		"nmap":           true,
		"bash":           true,
	}
	_, cgnatCIDR, _ = net.ParseCIDR("100.64.0.0/10")
)

// ScanAgenticProcs walks procRoot (/proc) and applies ShroudCloud Linux process-creation rules HOST-09..15, HOST-18.
func (m *Monitor) ScanAgenticProcs(procRoot string) {
	m.scanAgenticProcsSnap(procRoot, snapshotProcs(procRoot))
}

func (m *Monitor) scanAgenticProcsSnap(procRoot string, snap []procEntry) {
	for _, p := range snap {
		if p.cmdline == "" {
			continue
		}
		parentCmd := ""
		if p.comm == "crontab" {
			parentCmd = readParentCmdline(procRoot, p.pid)
		}
		m.EvaluateAgenticProcess(p.pid, p.comm, p.cmdline, parentCmd)
	}
}

// EvaluateAgenticProcess evaluates a single process (comm, cmdline, optional parentCmd) against HOST-09..15.
func (m *Monitor) EvaluateAgenticProcess(pid, comm, cmdline, parentCmd string) {
	m.EvaluateAgenticProcessWithOutcome(pid, comm, cmdline, parentCmd, "unknown")
}

// EvaluateAgenticProcessWithOutcome evaluates a single process with an explicit outcome
// ("attempted" for eBPF syscall-entry hooks, "unknown" for /proc snapshots).
func (m *Monitor) EvaluateAgenticProcessWithOutcome(pid, comm, cmdline, parentCmd, outcome string) {
	baseComm := strings.ToLower(filepath.Base(strings.TrimSpace(comm)))
	meta := map[string]string{
		"asset": "proc:" + baseComm,
		"pid":   pid,
	}

	// HOST-09: Numbered intent staging under /tmp or ARTEX authorized_keys append
	stageHit := false
	for _, mTok := range reArtexTmpStage.FindAllString(cmdline, -1) {
		if !reArtexArchExclude.MatchString(mTok) {
			stageHit = true
			break
		}
	}
	keyAppendHit := strings.Contains(cmdline, "authorized_keys") && reArtexAuthKeyCmd.MatchString(cmdline)
	probeHit := reAOFRuntimeProbe.MatchString(cmdline)
	if stageHit || keyAppendHit || probeHit {
		sev := "P1"
		if probeHit || keyAppendHit {
			sev = "P0"
		}
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-09",
			Severity: sev,
			Outcome:  outcome,
			Title:    "Agentic Offensive Framework Staging, Isolation Probe, or Key Append",
			Details:  fmt.Sprintf("pid=%s comm=%s matched offensive-framework runtime indicator", pid, baseComm),
			DedupKey: "artex-stage|" + baseComm + "|" + pid,
			Meta:     meta,
		})
	}

	// HOST-10: SSH remote port forward with private key under /tmp, /var/tmp, or /dev/shm
	if baseComm == "ssh" && reSSHRemoteFwd.MatchString(cmdline) && reSSHTmpKey.MatchString(cmdline) {
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-10",
			Severity: "P0",
			Outcome:  outcome,
			Title:    "SSH Remote Port Forward Using Throwaway Key Under /tmp",
			Details:  fmt.Sprintf("pid=%s comm=ssh remote forward with ephemeral key path", pid),
			DedupKey: "ssh-rfwd-tmp|" + pid,
			Meta:     meta,
		})
	}

	// HOST-11: Shell opening or writing to /dev/tcp or /dev/udp socket
	if (baseComm == "bash" || baseComm == "sh") && reDevTCPSocket.MatchString(cmdline) {
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-11",
			Severity: "P0",
			Outcome:  outcome,
			Title:    "Shell Using /dev/tcp or /dev/udp Socket",
			Details:  fmt.Sprintf("pid=%s comm=%s opened bash network pseudo-device", pid, baseComm),
			DedupKey: "devtcp|" + baseComm + "|" + pid,
			Meta:     meta,
		})
	}

	// HOST-12: setsid + nohup detaching payload from /tmp, /var/tmp, or /dev/shm
	if reSetsidDetachTmp.MatchString(cmdline) {
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-12",
			Severity: "P0",
			Outcome:  outcome,
			Title:    "Detached Payload Launched From /tmp via setsid nohup",
			Details:  fmt.Sprintf("pid=%s comm=%s detached execution from temp path", pid, baseComm),
			DedupKey: "setsid-tmp|" + pid,
			Meta:     meta,
		})
	}

	// HOST-13: SSH client forced to password authentication (scripted lateral movement)
	if baseComm == "ssh" &&
		strings.Contains(cmdline, "PreferredAuthentications=password") &&
		strings.Contains(cmdline, "PubkeyAuthentication=no") {
		sev := "P1"
		if strings.Contains(cmdline, "NumberOfPasswordPrompts=1") || strings.Contains(cmdline, "/tmp/.ap") {
			sev = "P0"
		}
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-13",
			Severity: sev,
			Outcome:  outcome,
			Title:    "SSH Client Forced to Scripted Password Authentication",
			Details:  fmt.Sprintf("pid=%s comm=ssh forced PreferredAuthentications=password and PubkeyAuthentication=no", pid),
			DedupKey: "ssh-pw-force|" + pid,
			Meta:     meta,
		})
	}

	// HOST-14: Reverse SOCKS / chisel client arguments under any binary name
	if strings.Contains(cmdline, "client") && reReverseSocksArgs.MatchString(cmdline) {
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-14",
			Severity: "P0",
			Outcome:  outcome,
			Title:    "Reverse SOCKS / Port-Forward Tunnel Client Detected",
			Details:  fmt.Sprintf("pid=%s comm=%s matched chisel-style 'client ... R:' arguments", pid, baseComm),
			DedupKey: "rev-socks|" + baseComm + "|" + pid,
			Meta:     meta,
		})
	}

	// HOST-15: crontab launched from Azure Run Command / Custom Script Extension path
	if baseComm == "crontab" && parentCmd != "" {
		for _, p := range azureRunCmdPaths {
			if strings.Contains(parentCmd, p) {
				m.disp.Emit(alert.Event{
					RuleID:   "HOST-15",
					Severity: "P0",
					Outcome:  outcome,
					Title:    "Crontab Persistence Launched From Cloud Run Command Script",
					Details:  fmt.Sprintf("pid=%s comm=crontab parent matched %s", pid, p),
					DedupKey: "cron-runcmd|" + pid,
					Meta:     meta,
				})
				break
			}
		}
	}

	// HOST-18: Unauthorized local LLM server started on a web/DB host
	if m.cfg.WatchLocalLLMServers && reLocalLLMServer.MatchString(cmdline) {
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-18",
			Severity: "P1",
			Outcome:  outcome,
			Title:    "Unauthorized Local LLM Server Started on Host",
			Details:  fmt.Sprintf("pid=%s comm=%s matched local model server pattern", pid, baseComm),
			DedupKey: "local-llm|" + baseComm + "|" + pid,
			Meta:     meta,
		})
	}
}

func (m *Monitor) evaluateLocalLLMOnly(pid, comm, cmdline string) {
	baseComm := strings.ToLower(filepath.Base(strings.TrimSpace(comm)))
	if m.cfg.WatchLocalLLMServers && reLocalLLMServer.MatchString(cmdline) {
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-18",
			Severity: "P1",
			Title:    "Unauthorized Local LLM Server Started on Host",
			Details:  fmt.Sprintf("pid=%s comm=%s matched local model server pattern", pid, baseComm),
			DedupKey: "local-llm|" + baseComm + "|" + pid,
			Meta:     map[string]string{"asset": "proc:" + baseComm, "pid": pid},
		})
	}
}

type tcpSocketConn struct {
	localPort int
	remIP     string
	remPort   int
}

// ScanProcSocketAnomalies correlates /proc/net/tcp socket inodes with /proc/<pid>/fd/* for HOST-16 and HOST-17.
func (m *Monitor) ScanProcSocketAnomalies(procRoot string, now time.Time) {
	tcpBytes, err := os.ReadFile(filepath.Join(procRoot, "net", "tcp"))
	if err != nil {
		return
	}
	inodeToConn := parseProcNetTCPInodes(string(tcpBytes))
	if len(inodeToConn) == 0 {
		return
	}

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
		isSSHD := comm == "sshd" || comm == "sshd-session"
		isSprayTool := sprayToolComms[comm] || strings.Contains(comm, "python")
		if !isSSHD && !isSprayTool {
			continue
		}

		fds, err := os.ReadDir(filepath.Join(procRoot, pid, "fd"))
		if err != nil {
			continue
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(procRoot, pid, "fd", fd.Name()))
			if err != nil {
				continue
			}
			if !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
				continue
			}
			inode := target[len("socket:[") : len(target)-1]
			conn, ok := inodeToConn[inode]
			if !ok {
				continue
			}

			// HOST-16 & HOST-17 via shared outbound evaluator (skip inbound SSH on port 22)
			if isSSHD && conn.localPort == 22 {
				continue
			}
			m.EvaluateOutboundConnect(pid, comm, conn.remIP, conn.remPort, now)
		}
	}
}

// EvaluateOutboundConnect evaluates a single outbound TCP connection (from /proc or eBPF sys_enter_connect)
// against HOST-16 (sshd public tunnel), HOST-17 (internal admin-port lateral spray), and HOST-30 (IMDS).
func (m *Monitor) EvaluateOutboundConnect(pid, comm, remIP string, remPort int, now time.Time) {
	m.EvaluateOutboundConnectWithOutcome(pid, comm, remIP, remPort, now, "unknown")
}

// EvaluateOutboundConnectWithOutcome evaluates a single outbound TCP connection with an explicit
// observation outcome ("attempted" for syscall-entry hooks, "unknown" or "succeeded" for /proc).
func (m *Monitor) EvaluateOutboundConnectWithOutcome(pid, comm, remIP string, remPort int, now time.Time, outcome string) {
	lowComm := strings.ToLower(strings.TrimSpace(comm))
	isSSHD := lowComm == "sshd" || lowComm == "sshd-session"
	isSprayTool := sprayToolComms[lowComm] || strings.Contains(lowComm, "python")
	verb := "connected to"
	if outcome == "attempted" {
		verb = "attempted connection to"
	}

	// HOST-30: Kernel-level cloud IMDS connect (169.254.169.254) from non-allowlisted process
	if m.cfg.WatchCloudMetadata && remIP == "169.254.169.254" && !imdsAllowComms[lowComm] {
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-30",
			Severity: "P0",
			Outcome:  outcome,
			Title:    "Cloud IMDS Connection (169.254.169.254) From Non-System Process",
			Details:  fmt.Sprintf("pid=%s comm=%s %s 169.254.169.254:%d", pid, lowComm, verb, remPort),
			DedupKey: "imds-conn|" + lowComm + "|" + pid,
			Meta: map[string]string{
				"ip":    remIP,
				"asset": "proc:" + lowComm,
				"pid":   pid,
			},
		})
	}

	if m.cfg.WatchAgenticProcs && isSSHD && !isNonPublicIP(remIP) && !m.allowedExt[remIP] {
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-16",
			Severity: "P1",
			Outcome:  outcome,
			Title:    "sshd Process Opening Outbound Connection to Public Address",
			Details:  fmt.Sprintf("pid=%s comm=%s %s %s:%d (possible SSH port-forward tunnel)", pid, lowComm, verb, remIP, remPort),
			DedupKey: "sshd-pub|" + remIP,
			Meta: map[string]string{
				"ip":    remIP,
				"asset": "proc:" + lowComm,
				"pid":   pid,
			},
		})
	}

	if m.cfg.WatchAgenticProcs && isSprayTool && adminPorts[remPort] && isRFC1918(remIP) {
		thresh := m.cfg.InternalSprayThreshold
		if thresh <= 0 {
			thresh = 10
		}
		cutoff := now.Add(-10 * time.Minute)
		// Correlate by process identity (comm + pid + optional /proc start time) rather than
		// merging unrelated PIDs that merely share the same executable name.
		procKey := lowComm + "|" + pid
		if st := readProcStartTime("/proc", pid); st != "" {
			procKey += "|" + st
		}

		m.mu.Lock()
		if m.internalAdminTargets == nil {
			m.internalAdminTargets = make(map[string]map[string]time.Time)
		}
		for k, b := range m.internalAdminTargets {
			for ip, ts := range b {
				if ts.Before(cutoff) {
					delete(b, ip)
				}
			}
			if len(b) == 0 && k != procKey {
				delete(m.internalAdminTargets, k)
			}
		}
		bucket := m.internalAdminTargets[procKey]
		if bucket == nil {
			bucket = make(map[string]time.Time)
			m.internalAdminTargets[procKey] = bucket
		}
		bucket[remIP] = now
		count := len(bucket)
		m.mu.Unlock()

		if count >= thresh {
			m.disp.Emit(alert.Event{
				RuleID:   "HOST-17",
				Severity: "P0",
				Outcome:  outcome,
				Title:    fmt.Sprintf("Linux Process (%s pid=%s) Reaching %d Internal Hosts on Admin Ports", lowComm, pid, count),
				Details:  fmt.Sprintf("pid=%s comm=%s latest=%s:%d distinct_hosts_10m=%d (threshold=%d)", pid, lowComm, remIP, remPort, count, thresh),
				DedupKey: "int-admin-spray|" + procKey,
				Meta: map[string]string{
					"ip":    remIP,
					"asset": "proc:" + lowComm,
					"pid":   pid,
				},
			})
		}
	}
}

func readProcStartTime(procRoot, pid string) string {
	if pid == "" {
		return ""
	}
	statB, err := os.ReadFile(filepath.Join(procRoot, pid, "stat"))
	if err != nil {
		return ""
	}
	s := string(statB)
	idx := strings.LastIndexByte(s, ')')
	if idx == -1 || idx+2 >= len(s) {
		return ""
	}
	// After ')', field 0 is state (stat field 3), so starttime (stat field 22) is index 19.
	rest := strings.Fields(s[idx+1:])
	if len(rest) <= 19 {
		return ""
	}
	return rest[19]
}

func parseProcNetTCPInodes(content string) map[string]tcpSocketConn {
	out := make(map[string]tcpSocketConn)
	for _, line := range strings.Split(content, "\n") {
		f := strings.Fields(line)
		// /proc/net/tcp columns: sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode
		if len(f) < 10 || f[3] != "01" {
			continue
		}
		_, localPort, okLocal := parseHexAddr(f[1])
		remIP, remPort, ok := parseHexAddr(f[2])
		if !ok || !okLocal {
			continue
		}
		inode := f[9]
		if inode != "" && inode != "0" {
			out[inode] = tcpSocketConn{localPort: localPort, remIP: remIP, remPort: remPort}
		}
	}
	return out
}

func readParentCmdline(procRoot, pid string) string {
	statB, err := os.ReadFile(filepath.Join(procRoot, pid, "stat"))
	if err != nil {
		return ""
	}
	// Format: pid (comm) state ppid ... — split after the last ')' to handle spaces in comm.
	s := string(statB)
	idx := strings.LastIndexByte(s, ')')
	if idx == -1 || idx+2 >= len(s) {
		return ""
	}
	rest := strings.Fields(s[idx+1:])
	if len(rest) < 2 || !isDigits(rest[1]) {
		return ""
	}
	ppid := rest[1]
	cmdB, err := os.ReadFile(filepath.Join(procRoot, ppid, "cmdline"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.ReplaceAll(string(cmdB), "\x00", " "))
}

func isRFC1918(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	return ip.IsPrivate()
}

func isNonPublicIP(ipStr string) bool {
	if isPrivateOrLoopback(ipStr) {
		return true
	}
	if ipStr == "168.63.129.16" {
		return true
	}
	ip := net.ParseIP(ipStr)
	if ip != nil && cgnatCIDR != nil && cgnatCIDR.Contains(ip) {
		return true
	}
	return false
}
