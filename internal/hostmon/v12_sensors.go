package hostmon

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/atrium-solutions/watchd/internal/alert"
)

// Runtime kernel, process, and file-integrity detection patterns (HOST-23..35).
var (
	reMemfdPath       = regexp.MustCompile(`^(?:memfd:|/proc/(?:self|[0-9]+)/fd/[0-9]+)`)
	reModLoadCmd      = regexp.MustCompile(`(?i)(?:^|[ /\t])(?:insmod|modprobe)\s+`)
	reContainerEsc    = regexp.MustCompile(`(?i)(?:release_agent|/var/run/docker\.sock|/run/containerd/containerd\.sock|\bnsenter\b[^\n]*-t\s*1\b|\bdebugfs\b)`)
	reLogClearCmd     = regexp.MustCompile(`(?i)(?:truncate\s+-s\s*0\s+/var/log/|>\s*/var/log/|shred\b[^\n]*/var/log/|\bhistory\s+-c\b)`)
	reHiddenExecPath  = regexp.MustCompile(`^/(?:tmp|var/tmp|dev/shm|home/[^/]+|root)/\.[^/]+$`)
	reSetcapDanger    = regexp.MustCompile(`(?i)\bsetcap\b[^\n]*(?:cap_setuid|cap_sys_admin|cap_sys_ptrace|cap_net_raw|cap_dac_override|cap_dac_read_search|cap_bpf)`)
	reAgentBypassMode = regexp.MustCompile(`(?i)(?:\bclaude\b[^\n]*--dangerously-skip-permissions|\bcodex\b[^\n]*(?:--yolo|--dangerously-bypass-approvals-and-sandbox)|\bgemini\b[^\n]*--yolo|\baider\b[^\n]*--yes-always)`)
	reModelWeightDrop = regexp.MustCompile(`(?i)(?:\bollama\s+pull\b|\bhuggingface-cli\s+download\b|\bhf\s+download\b|(?:curl|wget|aria2c|scp|rsync)\b[^\n]*\.(?:gguf|safetensors|ggml)\b)`)
	agentParentComms  = map[string]bool{
		"claude":   true,
		"codex":    true,
		"gemini":   true,
		"aider":    true,
		"opencode": true,
	}
	offensiveChildComms = map[string]bool{
		"nmap":     true,
		"masscan":  true,
		"sqlmap":   true,
		"ffuf":     true,
		"gobuster": true,
		"nuclei":   true,
		"hydra":    true,
		"nc":       true,
		"ncat":     true,
		"socat":    true,
		"chisel":   true,
		"rclone":   true,
	}
	webDBParentComms = map[string]bool{
		"nginx":    true,
		"apache2":  true,
		"httpd":    true,
		"php-fpm":  true,
		"caddy":    true,
		"gunicorn": true,
		"uvicorn":  true,
		"mysqld":   true,
		"mariadbd": true,
		"postgres": true,
	}
	shellChildComms = map[string]bool{
		"sh":   true,
		"bash": true,
		"dash": true,
		"ash":  true,
		"zsh":  true,
	}
	bpfRawSockAllow = map[string]bool{
		"watchd":          true,
		"tcpdump":         true,
		"tshark":          true,
		"dhclient":        true,
		"systemd-network": true,
		"cilium-agent":    true,
	}
	ptraceAllow = map[string]bool{
		"gdb":    true,
		"strace": true,
		"ltrace": true,
		"dlv":    true,
		"lldb":   true,
	}
	imdsAllowComms = map[string]bool{
		"google_guest_ag": true,
		"google_osconfig": true,
		"google_metadata": true,
		"gce-workload-ce": true,
		"amazon-ssm-agen": true,
		"cloud-init":      true,
	}
)

// EvaluateV12ExecProcess evaluates a single process (from /proc polling)
// against HOST-23 (fileless memfd), HOST-24 (web/DB worker spawning shell),
// HOST-25 (kernel module load), HOST-29 (container escape & log clearing), and HOST-32..35.
func (m *Monitor) EvaluateV12ExecProcess(pid, comm, parentComm, filename, cmdline string) {
	m.EvaluateV12ExecProcessWithOutcome(pid, comm, parentComm, filename, cmdline, "unknown")
}

// EvaluateV12ExecProcessWithOutcome evaluates a single process with an explicit outcome
// ("attempted" for eBPF sys_enter_execve entry hooks, "unknown" for /proc snapshots) so
// syscall-entry alerts never overstate unconfirmed execution or completed system changes.
func (m *Monitor) EvaluateV12ExecProcessWithOutcome(pid, comm, parentComm, filename, cmdline, outcome string) {
	baseComm := strings.ToLower(filepath.Base(strings.TrimSpace(comm)))
	baseParent := strings.ToLower(filepath.Base(strings.TrimSpace(parentComm)))
	meta := map[string]string{
		"asset": "proc:" + baseComm,
		"pid":   pid,
	}
	attempted := outcome == "attempted"

	// HOST-23: Fileless memfd_create / /proc/self/fd execution (T1620)
	if reMemfdPath.MatchString(filename) || reMemfdPath.MatchString(cmdline) {
		title := "Fileless Memory-Backed Execution (memfd_create / /proc/fd)"
		details := fmt.Sprintf("pid=%s comm=%s filename=%q executed from anonymous memory fd", pid, baseComm, filename)
		if attempted {
			title = "Fileless Memory-Backed Execution Attempted (memfd_create / /proc/fd)"
			details = fmt.Sprintf("pid=%s comm=%s filename=%q attempted execve from anonymous memory fd", pid, baseComm, filename)
		}
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-23",
			Severity: "P0",
			Outcome:  outcome,
			Title:    title,
			Details:  details,
			DedupKey: "memfd|" + baseComm + "|" + pid,
			Meta:     meta,
		})
	}

	// HOST-24: Web or database worker spawning an interactive shell (T1505.003)
	if shellChildComms[baseComm] && webDBParentComms[baseParent] {
		title := fmt.Sprintf("Web/DB Worker (%s) Spawned Shell (%s)", baseParent, baseComm)
		if attempted {
			title = fmt.Sprintf("Web/DB Worker (%s) Attempted Shell Exec (%s)", baseParent, baseComm)
		}
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-24",
			Severity: "P0",
			Outcome:  outcome,
			Title:    title,
			Details:  fmt.Sprintf("pid=%s parent=%s child=%s", pid, baseParent, baseComm),
			DedupKey: "webshell-spawn|" + baseParent + "|" + baseComm + "|" + pid,
			Meta:     meta,
		})
	}

	// HOST-25: Kernel module load command (insmod / modprobe)
	if reModLoadCmd.MatchString(cmdline) {
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-25",
			Severity: "P0",
			Outcome:  outcome,
			Title:    "Kernel Module Load Command Invoked (insmod/modprobe)",
			Details:  fmt.Sprintf("pid=%s comm=%s invoked kernel module loader", pid, baseComm),
			DedupKey: "lkm-cmd|" + baseComm + "|" + pid,
			Meta:     meta,
		})
	}

	// HOST-29: Container escape primitives (release_agent, docker.sock, nsenter, debugfs)
	if reContainerEsc.MatchString(cmdline) {
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-29",
			Severity: "P0",
			Outcome:  outcome,
			Title:    "Container Escape Primitive Detected",
			Details:  fmt.Sprintf("pid=%s comm=%s referenced release_agent, container socket, nsenter, or debugfs", pid, baseComm),
			DedupKey: "container-esc|" + baseComm + "|" + pid,
			Meta:     meta,
		})
	}

	// HOST-29 (anti-forensics): Log clearing or shell history wiping
	if reLogClearCmd.MatchString(cmdline) {
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-29",
			Severity: "P1",
			Outcome:  outcome,
			Title:    "Log Clearing or Shell History Wiping Attempted",
			Details:  fmt.Sprintf("pid=%s comm=%s attempted to truncate/shred /var/log or clear history", pid, baseComm),
			DedupKey: "log-clear|" + baseComm + "|" + pid,
			Meta:     meta,
		})
	}

	// HOST-32: Dot-hidden executable launched from temp or home directory (e.g. /tmp/.x)
	if reHiddenExecPath.MatchString(filename) {
		title := "Hidden Dot-File Binary Executed"
		details := fmt.Sprintf("pid=%s comm=%s executed hidden path %q", pid, baseComm, filename)
		if attempted {
			title = "Hidden Dot-File Binary Execution Attempted"
			details = fmt.Sprintf("pid=%s comm=%s attempted execve of hidden path %q", pid, baseComm, filename)
		}
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-32",
			Severity: "P0",
			Outcome:  outcome,
			Title:    title,
			Details:  details,
			DedupKey: "hidden-exec|" + filename + "|" + pid,
			Meta:     meta,
		})
	}

	// HOST-33: Linux file capability escalation via setcap
	if reSetcapDanger.MatchString(cmdline) {
		title := "Dangerous Linux Capability Assignment Invoked via setcap"
		if attempted {
			title = "Dangerous Linux Capability Assignment Attempted via setcap"
		}
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-33",
			Severity: "P0",
			Outcome:  outcome,
			Title:    title,
			Details:  fmt.Sprintf("pid=%s comm=%s invoked setcap with privileged capability", pid, baseComm),
			DedupKey: "setcap|" + baseComm + "|" + pid,
			Meta:     meta,
		})
	}

	// HOST-34: Coding agent running in bypass/auto-approve mode or spawning offensive tools
	if (agentParentComms[baseParent] && offensiveChildComms[baseComm]) || reAgentBypassMode.MatchString(cmdline) {
		sev := "P1"
		title := fmt.Sprintf("Coding Agent Launched in Unattended Bypass Mode (%s)", baseComm)
		if agentParentComms[baseParent] && offensiveChildComms[baseComm] {
			sev = "P0"
			if attempted {
				title = fmt.Sprintf("Coding Agent (%s) Attempted Offensive/Transfer Tool Exec (%s)", baseParent, baseComm)
			} else {
				title = fmt.Sprintf("Coding Agent (%s) Spawned Offensive/Transfer Tool (%s)", baseParent, baseComm)
			}
		}
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-34",
			Severity: sev,
			Outcome:  outcome,
			Title:    title,
			Details:  fmt.Sprintf("pid=%s parent=%s comm=%s", pid, baseParent, baseComm),
			DedupKey: "agent-bypass|" + baseParent + "|" + baseComm + "|" + pid,
			Meta:     meta,
		})
	}

	// HOST-35: Shadow LLM model-weight download/staging on a production server
	if reModelWeightDrop.MatchString(cmdline) {
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-35",
			Severity: "P1",
			Outcome:  outcome,
			Title:    "Unauthorized LLM Model Weights Download/Staging Detected",
			Details:  fmt.Sprintf("pid=%s comm=%s downloading or staging model weights (.gguf/.safetensors/ollama/hf)", pid, baseComm),
			DedupKey: "model-drop|" + baseComm + "|" + pid,
			Meta:     meta,
		})
	}
}

// EvaluateKernelEvent handles low-frequency kernel syscall and LSM events from eBPF:
// HOST-25 (finit_module), HOST-26 (BPF_PROG_LOAD / AF_PACKET), HOST-27 (ptrace injection),
// HOST-36 (cgroup IOC egress), and BPF LSM hooks.
// Syscall-entry hooks record Outcome: "attempted" because completion is not observed at entry.
func (m *Monitor) EvaluateKernelEvent(kind uint32, pid, comm string, arg0, arg1 uint32) {
	baseComm := strings.ToLower(filepath.Base(strings.TrimSpace(comm)))
	meta := map[string]string{
		"asset": "proc:" + baseComm,
		"pid":   pid,
	}

	switch kind {
	case 3: // EVENT_MODULE_LOAD (sys_enter_finit_module)
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-25",
			Severity: "P0",
			Outcome:  "attempted",
			Title:    "Post-Boot Kernel Module Load Attempted (finit_module)",
			Details:  fmt.Sprintf("pid=%s comm=%s attempted finit_module(flags=%d) at syscall entry", pid, baseComm, arg0),
			DedupKey: "finit-mod|" + baseComm + "|" + pid,
			Meta:     meta,
		})
	case 4: // EVENT_BPF_LOAD (sys_enter_bpf BPF_PROG_LOAD)
		if bpfRawSockAllow[baseComm] {
			return
		}
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-26",
			Severity: "P0",
			Outcome:  "attempted",
			Title:    "Unauthorized eBPF Program Load Attempted (BPF_PROG_LOAD)",
			Details:  fmt.Sprintf("pid=%s comm=%s attempted bpf(BPF_PROG_LOAD) outside allowlist", pid, baseComm),
			DedupKey: "bpf-load|" + baseComm + "|" + pid,
			Meta:     meta,
		})
	case 5: // EVENT_PTRACE (sys_enter_ptrace)
		if ptraceAllow[baseComm] {
			return
		}
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-27",
			Severity: "P0",
			Outcome:  "attempted",
			Title:    "Suspicious ptrace Code Injection / Process Attach Attempted",
			Details:  fmt.Sprintf("pid=%s comm=%s attempted ptrace(req=%d, target_pid=%d)", pid, baseComm, arg0, arg1),
			DedupKey: "ptrace|" + baseComm + "|" + pid,
			Meta:     meta,
		})
	case 6: // EVENT_RAW_SOCKET (sys_enter_socket AF_PACKET)
		if bpfRawSockAllow[baseComm] {
			return
		}
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-26",
			Severity: "P0",
			Outcome:  "attempted",
			Title:    "Raw AF_PACKET Socket Creation Attempted (BPFDoor / Packet Sniffer Indicator)",
			Details:  fmt.Sprintf("pid=%s comm=%s attempted AF_PACKET socket(type=%d)", pid, baseComm, arg1),
			DedupKey: "af-packet|" + baseComm + "|" + pid,
			Meta:     meta,
		})
	case 7: // EVENT_IOC_EGRESS (cgroup_skb/egress matched in-kernel ioc_ipv4 map)
		ip := fmt.Sprintf("%d.%d.%d.%d", byte(arg0), byte(arg0>>8), byte(arg0>>16), byte(arg0>>24))
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-36",
			Severity: "P0",
			Outcome:  "attempted",
			Title:    fmt.Sprintf("Kernel Egress Packet Matched IOC Indicator Map (%s)", ip),
			Details:  fmt.Sprintf("pid=%s comm=%s dst_ip=%s proto=%d (cgroup_skb/egress)", pid, baseComm, ip, arg1),
			DedupKey: "ioc-egress|" + ip,
			Meta:     map[string]string{"asset": "proc:" + baseComm, "pid": pid, "ip": ip},
		})
	case 8: // EVENT_LSM_PTRACE (lsm/ptrace_access_check — TOCTOU/io_uring resistant)
		if ptraceAllow[baseComm] {
			return
		}
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-27",
			Severity: "P0",
			Outcome:  "attempted",
			Title:    "BPF LSM: Suspicious ptrace_access_check Observed",
			Details:  fmt.Sprintf("pid=%s comm=%s triggered lsm/ptrace_access_check (mode=%d) outside allowlist", pid, baseComm, arg0),
			DedupKey: "lsm-ptrace|" + baseComm + "|" + pid,
			Meta:     meta,
		})
	case 9: // EVENT_LSM_FILE_OPEN (lsm/file_open passive observation telemetry — distinct heuristic rule HOST-37)
		// Low-noise observation hook; never shares HOST-28 (CONFIRMED_HOSTILE FIM) so Ward never promotes it to PRIMARY.
		if offensiveChildComms[baseComm] {
			m.disp.Emit(alert.Event{
				RuleID:        "HOST-37",
				Severity:      "P2",
				Verdict:       "SUSPICIOUS_VERIFY",
				Confidence:    60,
				EvidenceClass: "HEURISTIC",
				Outcome:       "attempted",
				Title:         "BPF LSM: Offensive Tool file_open Observed",
				Details:       fmt.Sprintf("pid=%s comm=%s triggered lsm/file_open", pid, baseComm),
				DedupKey:      "lsm-fopen|" + baseComm + "|" + pid,
				Meta:          meta,
			})
		}
	}
}

// ScanSystemPersistenceFIM implements HOST-28: watches /etc/ld.so.preload, /etc/sudoers, /etc/pam.d/*,
// /etc/systemd/system/*.service, and /etc/shadow for unauthorized edits, creations, or symlinks.
func (m *Monitor) ScanSystemPersistenceFIM(globs []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.integ == nil {
		m.integ = newIntegrityState()
	}
	first := !m.integ.initialized
	next := make(map[string]string, len(m.integ.sysFIMHash))

	for _, pat := range globs {
		matches, err := filepath.Glob(pat)
		if err != nil {
			continue
		}
		for _, full := range matches {
			if linfo, lerr := os.Lstat(full); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
				if target, rerr := os.Readlink(full); rerr == nil && strings.HasPrefix(full, "/etc/systemd/system/") {
					if target == "/dev/null" || strings.HasPrefix(target, "/usr/lib/systemd/system/") || strings.HasPrefix(target, "/lib/systemd/system/") {
						continue
					}
				}
				m.disp.Emit(alert.Event{
					RuleID:   "HOST-28",
					Severity: "P0",
					Title:    "Symlink Detected at Monitored System Persistence Path",
					Details:  fmt.Sprintf("path=%s is a symlink", full),
					DedupKey: "sysfim-sym|" + full,
					Meta:     map[string]string{"asset": "file:" + full},
				})
				continue
			}
			data, err := readRegularFileLimited(full, 2*1024*1024)
			if err != nil {
				if !os.IsNotExist(err) {
					m.unreadableFiles.Add(1)
					if prev, ok := m.integ.sysFIMHash[full]; ok {
						next[full] = prev
					}
				}
				continue
			}
			sum := sha256.Sum256(data)
			h := hex.EncodeToString(sum[:])
			next[full] = h

			// Non-empty /etc/ld.so.preload is always high-signal userland rootkit persistence
			if filepath.Base(full) == "ld.so.preload" && len(strings.TrimSpace(string(data))) > 0 {
				m.disp.Emit(alert.Event{
					RuleID:   "HOST-28",
					Severity: "P0",
					Title:    "Non-Empty /etc/ld.so.preload Detected (LD_PRELOAD Persistence)",
					Details:  fmt.Sprintf("path=%s sha256=%s", full, h),
					DedupKey: "ldpreload|" + h,
					Meta:     map[string]string{"asset": "file:" + full},
				})
				continue
			}
			if !first {
				if prev, seen := m.integ.sysFIMHash[full]; !seen || prev != h {
					action := "Created"
					if seen {
						action = "Modified"
					}
					m.disp.Emit(alert.Event{
						RuleID:   "HOST-28",
						Severity: "P0",
						Title:    fmt.Sprintf("Critical System Auth/Persistence File %s", action),
						Details:  fmt.Sprintf("path=%s new_sha256=%s", full, h),
						DedupKey: "sysfim|" + full + "|" + h,
						Meta:     map[string]string{"asset": "file:" + full},
					})
				}
			}
		}
	}
	// Bidirectional deletion check: distinguish confirmed-absent from transient unreadable.
	if !first {
		for prevPath, prevHash := range m.integ.sysFIMHash {
			if _, ok := next[prevPath]; ok {
				continue
			}
			switch classifyMissingFile(prevPath) {
			case fileStateAbsent:
				m.disp.Emit(alert.Event{
					RuleID:   "HOST-28",
					Severity: "P0",
					Title:    "Critical System Auth/Persistence File Deleted",
					Details:  fmt.Sprintf("path=%s prev_sha256=%s", prevPath, prevHash),
					DedupKey: "sysfim-del|" + prevPath,
					Meta:     map[string]string{"asset": "file:" + prevPath},
				})
			case fileStateUnreadable:
				m.unreadableFiles.Add(1)
				next[prevPath] = prevHash
			}
		}
	}
	m.integ.sysFIMHash = next
}

// ScanDeletedBinaryProcs implements deleted-binary execution detection (HOST-29 / T1070.004)
// and /proc-fallback checks for HOST-23/24/25/29 over a shared procEntry snapshot.
func (m *Monitor) ScanV12ProcsSnap(procRoot string, snap []procEntry) {
	allowDel := make(map[string]bool, len(m.cfg.DeletedExeAllowlist))
	for _, a := range m.cfg.DeletedExeAllowlist {
		allowDel[strings.ToLower(strings.TrimSpace(a))] = true
	}
	for _, p := range snap {
		exe, _ := os.Readlink(filepath.Join(procRoot, p.pid, "exe"))
		if exe != "" && strings.HasSuffix(exe, " (deleted)") && !allowDel[strings.ToLower(p.comm)] {
			m.disp.Emit(alert.Event{
				RuleID:   "HOST-29",
				Severity: "P1",
				Title:    "Process Executing From Deleted Binary on Disk",
				Details:  fmt.Sprintf("pid=%s comm=%s exe=%q", p.pid, p.comm, exe),
				DedupKey: "del-exe|" + p.comm + "|" + p.pid,
				Meta:     map[string]string{"asset": "proc:" + p.comm, "pid": p.pid},
			})
		}
		parentComm := ""
		if NeedsParentComm(p.comm) {
			parentComm = ReadParentComm(procRoot, p.pid)
		}
		m.EvaluateV12ExecProcess(p.pid, p.comm, parentComm, exe, p.cmdline)
	}
}

// NeedsParentComm reports whether comm requires parent-process resolution for HOST-24 or HOST-34.
// Shared between /proc polling and eBPF sys_enter_execve dispatch so both paths have identical coverage.
func NeedsParentComm(comm string) bool {
	low := strings.ToLower(filepath.Base(strings.TrimSpace(comm)))
	return shellChildComms[low] || offensiveChildComms[low]
}

// ReadParentComm reads the parent process comm from /proc/<pid>/stat -> /proc/<ppid>/comm.
func ReadParentComm(procRoot, pid string) string {
	statB, err := os.ReadFile(filepath.Join(procRoot, pid, "stat"))
	if err != nil {
		return ""
	}
	s := string(statB)
	idx := strings.LastIndexByte(s, ')')
	if idx == -1 || idx+2 >= len(s) {
		return ""
	}
	rest := strings.Fields(s[idx+1:])
	if len(rest) < 2 || !isDigits(rest[1]) {
		return ""
	}
	commB, err := os.ReadFile(filepath.Join(procRoot, rest[1], "comm"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(commB))
}
