package hostmon

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/NakliTechie/sec-watcher/internal/alert"
)

var (
	reRogueUDF    = regexp.MustCompile(`(?i)(udf_sys_exec|sys_exec|sys_eval|lib_mysqludf|raptor_udf)`)
	reWebShellExt = regexp.MustCompile(`(?i)\.(php|phtml|jsp|jspx|sh)$`)
)

type IntegrityState struct {
	initialized bool
	pluginHash  map[string]string
	webCronHash map[string]string
	sshHash     map[string]string
	passwdLines map[string]bool
}

func newIntegrityState() *IntegrityState {
	return &IntegrityState{
		pluginHash:  make(map[string]string),
		webCronHash: make(map[string]string),
		sshHash:     make(map[string]string),
		passwdLines: make(map[string]bool),
	}
}

func (m *Monitor) matchesRogueSSH(b []byte) bool {
	for _, re := range m.rogueSSHRe {
		if re.Match(b) {
			return true
		}
	}
	return false
}

func (m *Monitor) matchesRogueFile(name string) bool {
	for _, re := range m.rogueFileRe {
		if re.MatchString(name) {
			return true
		}
	}
	return false
}

// ScanMySQLPlugins implements HOST-04: watches MySQL plugin directories for new/modified/malicious .so files.
func (m *Monitor) ScanMySQLPlugins(dirs []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.integ == nil {
		m.integ = newIntegrityState()
	}
	first := len(m.integ.pluginHash) == 0 && !m.integ.initialized

	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".so") {
				continue
			}
			full := filepath.Join(dir, e.Name())
			h, err := hashFileSHA256(full)
			if err != nil {
				continue
			}
			if reRogueUDF.MatchString(e.Name()) {
				m.disp.Emit(alert.Event{
					RuleID:   "HOST-04",
					Severity: "P0",
					Title:    "Malicious MySQL UDF Plugin Found on Disk",
					Details:  fmt.Sprintf("path=%s sha256=%s", full, h),
					DedupKey: full,
				})
				m.integ.pluginHash[full] = h
				continue
			}
			prev, seen := m.integ.pluginHash[full]
			if !first && (!seen || prev != h) {
				kind := "New"
				if seen {
					kind = "Modified"
				}
				m.disp.Emit(alert.Event{
					RuleID:   "HOST-04",
					Severity: "P0",
					Title:    kind + " MySQL Plugin (.so) Detected",
					Details:  fmt.Sprintf("path=%s sha256=%s", full, h),
					DedupKey: full + "|" + h,
				})
			}
			m.integ.pluginHash[full] = h
		}
	}
}

// ScanWebAndCron implements HOST-05: watches web roots and cron directories for new, modified, or rogue files.
func (m *Monitor) ScanWebAndCron(webDirs, cronDirs []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.integ == nil {
		m.integ = newIntegrityState()
	}
	first := len(m.integ.webCronHash) == 0 && !m.integ.initialized

	checkFile := func(full, kindLabel string) {
		h, err := hashFileSHA256(full)
		if err != nil {
			return
		}
		if m.matchesRogueFile(filepath.Base(full)) {
			m.disp.Emit(alert.Event{
				RuleID:   "HOST-05",
				Severity: "P0",
				Title:    "Known Rogue Webshell / Cron Artifact Detected",
				Details:  fmt.Sprintf("type=%s path=%s sha256=%s", kindLabel, full, h),
				DedupKey: full,
			})
			m.integ.webCronHash[full] = h
			return
		}
		prev, seen := m.integ.webCronHash[full]
		if !first && (!seen || prev != h) {
			action := "New"
			if seen {
				action = "Modified"
			}
			m.disp.Emit(alert.Event{
				RuleID:   "HOST-05",
				Severity: "P0",
				Title:    fmt.Sprintf("%s %s Persistence File Detected", action, kindLabel),
				Details:  fmt.Sprintf("path=%s sha256=%s", full, h),
				DedupKey: full + "|" + h,
			})
		}
		m.integ.webCronHash[full] = h
	}

	for _, dir := range webDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() && reWebShellExt.MatchString(e.Name()) {
				checkFile(filepath.Join(dir, e.Name()), "Webshell")
			}
		}
	}
	for _, dir := range cronDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				checkFile(filepath.Join(dir, e.Name()), "Cron")
			}
		}
	}
}

// ScanSSHAndPasswd implements HOST-06: watches authorized_keys and /etc/passwd for rogue or modified keys/users.
func (m *Monitor) ScanSSHAndPasswd(sshGlobs []string, passwdPath string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.integ == nil {
		m.integ = newIntegrityState()
	}
	first := len(m.integ.sshHash) == 0 && len(m.integ.passwdLines) == 0 && !m.integ.initialized

	for _, pat := range sshGlobs {
		matches, err := filepath.Glob(pat)
		if err != nil {
			continue
		}
		for _, full := range matches {
			data, err := os.ReadFile(full)
			if err != nil {
				continue
			}
			sum := sha256.Sum256(data)
			h := hex.EncodeToString(sum[:])

			if m.matchesRogueSSH(data) {
				m.disp.Emit(alert.Event{
					RuleID:   "HOST-06",
					Severity: "P0",
					Title:    "Rogue SSH Key Present in authorized_keys",
					Details:  fmt.Sprintf("path=%s matched configured rogue_ssh_patterns", full),
					DedupKey: full + "|rogue",
				})
			} else if !first {
				if prev, seen := m.integ.sshHash[full]; !seen || prev != h {
					m.disp.Emit(alert.Event{
						RuleID:   "HOST-06",
						Severity: "P0",
						Title:    "SSH authorized_keys Created or Modified",
						Details:  fmt.Sprintf("path=%s new_sha256=%s", full, h),
						DedupKey: full + "|" + h,
					})
				}
			}
			m.integ.sshHash[full] = h
		}
	}

	if passwdPath != "" {
		if data, err := os.ReadFile(passwdPath); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				user := strings.SplitN(line, ":", 2)[0]
				if m.matchesRogueSSH([]byte(user)) {
					m.disp.Emit(alert.Event{
						RuleID:   "HOST-06",
						Severity: "P0",
						Title:    "Rogue Local Account Present in /etc/passwd",
						Details:  fmt.Sprintf("user=%s path=%s", user, passwdPath),
						DedupKey: "user|" + user,
					})
				} else if !first && !m.integ.passwdLines[line] {
					m.disp.Emit(alert.Event{
						RuleID:   "HOST-06",
						Severity: "P0",
						Title:    "New or Modified User Entry in /etc/passwd",
						Details:  fmt.Sprintf("user=%s path=%s", user, passwdPath),
						DedupKey: "passwd|" + user,
					})
				}
				m.integ.passwdLines[line] = true
			}
		}
	}
}

// ScanProcMemScraping implements HOST-07: inspects procRoot (/proc) for processes opening /proc/<protected_pid>/mem
// or executing binaries/scripts directly from /tmp or /dev/shm.
func (m *Monitor) ScanProcMemScraping(procRoot string, protectedProcs []string) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return
	}

	protSet := make(map[string]bool, len(protectedProcs))
	for _, p := range protectedProcs {
		protSet[strings.ToLower(strings.TrimSpace(p))] = true
	}

	protectedPIDs := make(map[string]string)
	for _, e := range entries {
		if !e.IsDir() || !isDigits(e.Name()) {
			continue
		}
		commB, err := os.ReadFile(filepath.Join(procRoot, e.Name(), "comm"))
		if err != nil {
			continue
		}
		comm := strings.ToLower(strings.TrimSpace(string(commB)))
		for target := range protSet {
			if strings.Contains(comm, target) {
				protectedPIDs[e.Name()] = comm
				break
			}
		}
	}

	for _, e := range entries {
		if !e.IsDir() || !isDigits(e.Name()) {
			continue
		}
		pid := e.Name()
		cmdB, _ := os.ReadFile(filepath.Join(procRoot, pid, "cmdline"))
		cmdline := strings.TrimSpace(strings.ReplaceAll(string(cmdB), "\x00", " "))

		if exe, err := os.Readlink(filepath.Join(procRoot, pid, "exe")); err == nil {
			if strings.HasPrefix(exe, "/tmp/") || strings.HasPrefix(exe, "/dev/shm/") {
				m.disp.Emit(alert.Event{
					RuleID:   "HOST-07",
					Severity: "P0",
					Title:    "Process Executing Directly from /tmp or /dev/shm",
					Details:  fmt.Sprintf("pid=%s exe=%s cmd=%s", pid, exe, cmdline),
					DedupKey: "tmpexec|" + exe,
				})
			}
		}
		if strings.Contains(cmdline, "/proc/") && strings.Contains(cmdline, "/mem") {
			m.disp.Emit(alert.Event{
				RuleID:   "HOST-07",
				Severity: "P0",
				Title:    "Suspected Memory-Scraping Process Running",
				Details:  fmt.Sprintf("pid=%s cmd=%s", pid, cmdline),
				DedupKey: "memcmd|" + pid,
			})
		}

		fdDir := filepath.Join(procRoot, pid, "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			for pPid, pComm := range protectedPIDs {
				if pid == pPid {
					continue
				}
				if strings.HasSuffix(target, "/"+pPid+"/mem") || target == "/proc/"+pPid+"/mem" {
					m.disp.Emit(alert.Event{
						RuleID:   "HOST-07",
						Severity: "P0",
						Title:    "Process Memory Scraping (/proc/<pid>/mem) Detected",
						Details:  fmt.Sprintf("scraper_pid=%s cmd=%q opened %s (target=%s)", pid, cmdline, target, pComm),
						DedupKey: pid + "|" + pPid,
					})
				}
			}
		}
	}
}

// ScanCloudMetadataTheft implements HOST-08: detects non-system processes querying 169.254.169.254
// or metadata.google.internal for cloud instance OAuth/IAM tokens.
func (m *Monitor) ScanCloudMetadataTheft(procRoot string) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return
	}
	allowComms := map[string]bool{
		"google_guest_ag": true,
		"google_osconfig": true,
		"google_metadata": true,
		"gce-workload-ce": true,
		"amazon-ssm-agen": true,
		"cloud-init":      true,
		"sec-watcher":     true,
	}
	for _, e := range entries {
		if !e.IsDir() || !isDigits(e.Name()) {
			continue
		}
		pid := e.Name()
		commB, _ := os.ReadFile(filepath.Join(procRoot, pid, "comm"))
		comm := strings.ToLower(strings.TrimSpace(string(commB)))
		if allowComms[comm] {
			continue
		}
		cmdB, err := os.ReadFile(filepath.Join(procRoot, pid, "cmdline"))
		if err != nil || len(cmdB) == 0 {
			continue
		}
		cmdline := strings.TrimSpace(strings.ReplaceAll(string(cmdB), "\x00", " "))
		low := strings.ToLower(cmdline)
		if strings.Contains(low, "169.254.169.254") || strings.Contains(low, "metadata.google.internal") {
			m.disp.Emit(alert.Event{
				RuleID:   "HOST-08",
				Severity: "P0",
				Title:    "Cloud Metadata Token Theft Attempt (169.254.169.254)",
				Details:  fmt.Sprintf("pid=%s comm=%s cmd=%s", pid, comm, cmdline),
				DedupKey: "meta|" + comm + "|" + pid,
			})
		}
	}
}

func (m *Monitor) markIntegrityInitialized() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.integ == nil {
		m.integ = newIntegrityState()
	}
	m.integ.initialized = true
}

func hashFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, 32*1024*1024)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
