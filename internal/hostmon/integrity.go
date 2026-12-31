package hostmon

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/atrium-solutions/watchd/internal/alert"
)

var (
	reRogueUDF    = regexp.MustCompile(`(?i)(udf_sys_exec|sys_exec|sys_eval|lib_mysqludf|raptor_udf)`)
	reWebShellExt = regexp.MustCompile(`(?i)\.(php|phtml|jsp|jspx|sh)$`)
	reArtexKeyTag = regexp.MustCompile(`(ARTX[0-9]+-[0-9]{10}|artex-tunnel-[0-9]+)`)
)

type IntegrityState struct {
	initialized    bool
	pluginHash     map[string]string
	webCronHash    map[string]string
	sshHash        map[string]string
	cloudCredHash  map[string]string
	sysFIMHash     map[string]string
	passwdUsers    map[string]string // user -> full passwd line
	ipForwardVal   string
	rpFilterVals   map[string]string
	corePatternVal string
	unprivBPFVal   string
}

func newIntegrityState() *IntegrityState {
	return &IntegrityState{
		pluginHash:    make(map[string]string),
		webCronHash:   make(map[string]string),
		sshHash:       make(map[string]string),
		cloudCredHash: make(map[string]string),
		sysFIMHash:    make(map[string]string),
		passwdUsers:   make(map[string]string),
		rpFilterVals:  make(map[string]string),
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

type fileObsState int

const (
	fileStatePresent fileObsState = iota
	fileStateAbsent
	fileStateUnreadable
)

func classifyMissingFile(path string) fileObsState {
	_, err := os.Lstat(path)
	if err == nil {
		// File still exists on disk but could not be read (e.g. transient EACCES/EIO)
		return fileStateUnreadable
	}
	if os.IsNotExist(err) {
		return fileStateAbsent
	}
	return fileStateUnreadable
}

// ScanMySQLPlugins implements HOST-04: watches MySQL plugin directories for new/modified/deleted/malicious .so files.
func (m *Monitor) ScanMySQLPlugins(dirs []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.integ == nil {
		m.integ = newIntegrityState()
	}
	first := len(m.integ.pluginHash) == 0 && !m.integ.initialized
	next := make(map[string]string, len(m.integ.pluginHash))

	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if !os.IsNotExist(err) {
				m.unreadableFiles.Add(1)
			}
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".so") {
				continue
			}
			full := filepath.Join(dir, e.Name())
			h, err := hashRegularFileSHA256(full)
			if err != nil {
				if !os.IsNotExist(err) {
					m.unreadableFiles.Add(1)
					if prev, ok := m.integ.pluginHash[full]; ok {
						next[full] = prev
					}
				}
				continue
			}
			next[full] = h
			if reRogueUDF.MatchString(e.Name()) {
				m.disp.Emit(alert.Event{
					RuleID:   "HOST-04",
					Severity: "P0",
					Title:    "Malicious MySQL UDF Plugin Found on Disk",
					Details:  fmt.Sprintf("path=%s sha256=%s", full, h),
					DedupKey: full,
				})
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
		}
	}
	if !first {
		for prevPath, prevHash := range m.integ.pluginHash {
			if _, ok := next[prevPath]; ok {
				continue
			}
			switch classifyMissingFile(prevPath) {
			case fileStateAbsent:
				m.disp.Emit(alert.Event{
					RuleID:   "HOST-04",
					Severity: "P1",
					Title:    "MySQL Plugin (.so) Deleted from Disk",
					Details:  fmt.Sprintf("path=%s prev_sha256=%s", prevPath, prevHash),
					DedupKey: "plugin-del|" + prevPath,
				})
			case fileStateUnreadable:
				m.unreadableFiles.Add(1)
				next[prevPath] = prevHash
			}
		}
	}
	m.integ.pluginHash = next
}

// ScanWebAndCron implements HOST-05: watches web roots and cron directories for new, modified, deleted, or rogue files.
func (m *Monitor) ScanWebAndCron(webDirs, cronDirs []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.integ == nil {
		m.integ = newIntegrityState()
	}
	first := len(m.integ.webCronHash) == 0 && !m.integ.initialized
	next := make(map[string]string, len(m.integ.webCronHash))

	checkFile := func(full, kindLabel string) {
		h, err := hashRegularFileSHA256(full)
		if err != nil {
			if !os.IsNotExist(err) {
				m.unreadableFiles.Add(1)
				if prev, ok := m.integ.webCronHash[full]; ok {
					next[full] = prev
				}
			}
			return
		}
		next[full] = h
		if m.matchesRogueFile(filepath.Base(full)) {
			m.disp.Emit(alert.Event{
				RuleID:   "HOST-05",
				Severity: "P0",
				Title:    "Known Rogue Webshell / Cron Artifact Detected",
				Details:  fmt.Sprintf("type=%s path=%s sha256=%s", kindLabel, full, h),
				DedupKey: full,
			})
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
	}

	for _, dir := range webDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if !os.IsNotExist(err) {
				m.unreadableFiles.Add(1)
			}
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
			if !os.IsNotExist(err) {
				m.unreadableFiles.Add(1)
			}
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				checkFile(filepath.Join(dir, e.Name()), "Cron")
			}
		}
	}
	if !first {
		for prevPath, prevHash := range m.integ.webCronHash {
			if _, ok := next[prevPath]; ok {
				continue
			}
			switch classifyMissingFile(prevPath) {
			case fileStateAbsent:
				m.disp.Emit(alert.Event{
					RuleID:   "HOST-05",
					Severity: "P1",
					Title:    "Monitored Web/Cron File Deleted",
					Details:  fmt.Sprintf("path=%s prev_sha256=%s", prevPath, prevHash),
					DedupKey: "webcron-del|" + prevPath,
				})
			case fileStateUnreadable:
				m.unreadableFiles.Add(1)
				next[prevPath] = prevHash
			}
		}
	}
	m.integ.webCronHash = next
}

// ScanSSHAndPasswd implements HOST-06: watches authorized_keys and /etc/passwd for rogue, modified, or deleted keys/users.
func (m *Monitor) ScanSSHAndPasswd(sshGlobs []string, passwdPath string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.integ == nil {
		m.integ = newIntegrityState()
	}
	first := len(m.integ.sshHash) == 0 && len(m.integ.passwdUsers) == 0 && !m.integ.initialized
	nextSSH := make(map[string]string, len(m.integ.sshHash))

	for _, pat := range sshGlobs {
		matches, err := filepath.Glob(pat)
		if err != nil {
			continue
		}
		for _, full := range matches {
			if linfo, lerr := os.Lstat(full); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
				m.disp.Emit(alert.Event{
					RuleID:   "HOST-06",
					Severity: "P0",
					Title:    "Symlink Detected at SSH authorized_keys Path",
					Details:  fmt.Sprintf("path=%s is a symlink (possible FIM bypass)", full),
					DedupKey: full + "|symlink",
				})
				continue
			}
			data, err := readRegularFileLimited(full, 2*1024*1024)
			if err != nil {
				if !os.IsNotExist(err) {
					m.unreadableFiles.Add(1)
					if prev, ok := m.integ.sshHash[full]; ok {
						nextSSH[full] = prev
					}
				}
				continue
			}
			sum := sha256.Sum256(data)
			h := hex.EncodeToString(sum[:])
			nextSSH[full] = h

			if m.matchesRogueSSH(data) || reArtexKeyTag.Match(data) {
				m.disp.Emit(alert.Event{
					RuleID:   "HOST-06",
					Severity: "P0",
					Title:    "Rogue SSH Key Present in authorized_keys",
					Details:  fmt.Sprintf("path=%s matched rogue_ssh_patterns or ARTEX key tag", full),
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
		}
	}
	if !first {
		for prevPath, prevHash := range m.integ.sshHash {
			if _, ok := nextSSH[prevPath]; ok {
				continue
			}
			switch classifyMissingFile(prevPath) {
			case fileStateAbsent:
				m.disp.Emit(alert.Event{
					RuleID:   "HOST-06",
					Severity: "P1",
					Title:    "SSH authorized_keys File Deleted",
					Details:  fmt.Sprintf("path=%s prev_sha256=%s", prevPath, prevHash),
					DedupKey: "ssh-del|" + prevPath,
				})
			case fileStateUnreadable:
				m.unreadableFiles.Add(1)
				nextSSH[prevPath] = prevHash
			}
		}
	}
	m.integ.sshHash = nextSSH

	if passwdPath != "" {
		if data, err := readRegularFileLimited(passwdPath, 4*1024*1024); err == nil {
			nextUsers := make(map[string]string, len(m.integ.passwdUsers))
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				user := strings.SplitN(line, ":", 2)[0]
				nextUsers[user] = line
				if m.matchesRogueSSH([]byte(user)) {
					m.disp.Emit(alert.Event{
						RuleID:   "HOST-06",
						Severity: "P0",
						Title:    "Rogue Local Account Present in /etc/passwd",
						Details:  fmt.Sprintf("user=%s path=%s", user, passwdPath),
						DedupKey: "user|" + user,
					})
				} else if !first {
					if prev, ok := m.integ.passwdUsers[user]; !ok || prev != line {
						m.disp.Emit(alert.Event{
							RuleID:   "HOST-06",
							Severity: "P0",
							Title:    "New or Modified User Entry in /etc/passwd",
							Details:  fmt.Sprintf("user=%s path=%s", user, passwdPath),
							DedupKey: "passwd|" + user,
						})
					}
				}
			}
			m.integ.passwdUsers = nextUsers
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
		commB, _ := os.ReadFile(filepath.Join(procRoot, pid, "comm"))
		comm := strings.TrimSpace(string(commB))
		cmdB, _ := os.ReadFile(filepath.Join(procRoot, pid, "cmdline"))
		cmdline := strings.TrimSpace(strings.ReplaceAll(string(cmdB), "\x00", " "))

		if exe, err := os.Readlink(filepath.Join(procRoot, pid, "exe")); err == nil {
			if strings.HasPrefix(exe, "/tmp/") || strings.HasPrefix(exe, "/dev/shm/") {
				m.disp.Emit(alert.Event{
					RuleID:   "HOST-07",
					Severity: "P0",
					Title:    "Process Executing Directly from /tmp or /dev/shm",
					Details:  fmt.Sprintf("pid=%s comm=%s exe=%s", pid, comm, exe),
					DedupKey: "tmpexec|" + exe,
				})
			}
		}
		if strings.Contains(cmdline, "/proc/") && strings.Contains(cmdline, "/mem") {
			m.disp.Emit(alert.Event{
				RuleID:   "HOST-07",
				Severity: "P0",
				Title:    "Suspected Memory-Scraping Process Running",
				Details:  fmt.Sprintf("pid=%s comm=%s accessed /proc/*/mem in arguments", pid, comm),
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
						Details:  fmt.Sprintf("scraper_pid=%s comm=%s opened %s (target=%s)", pid, comm, target, pComm),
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
	m.scanCloudMetadataSnap(procRoot, snapshotProcs(procRoot))
}

func (m *Monitor) scanCloudMetadataSnap(procRoot string, snap []procEntry) {
	allowComms := map[string]bool{
		"google_guest_ag": true,
		"google_osconfig": true,
		"google_metadata": true,
		"gce-workload-ce": true,
		"amazon-ssm-agen": true,
		"cloud-init":      true,
	}
	for _, p := range snap {
		if p.cmdline == "" {
			continue
		}
		comm := strings.ToLower(p.comm)
		if allowComms[comm] {
			if exe, err := os.Readlink(filepath.Join(procRoot, p.pid, "exe")); err == nil && isSystemBinaryPath(exe) {
				continue
			}
		}
		low := strings.ToLower(p.cmdline)
		if strings.Contains(low, "169.254.169.254") || strings.Contains(low, "metadata.google.internal") {
			m.disp.Emit(alert.Event{
				RuleID:   "HOST-08",
				Severity: "P0",
				Title:    "Cloud Metadata Token Theft Attempt (169.254.169.254)",
				Details:  fmt.Sprintf("pid=%s comm=%s queried cloud metadata endpoint", p.pid, comm),
				DedupKey: "meta|" + comm + "|" + p.pid,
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

func hashRegularFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("skip non-regular file %s", path)
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, 16*1024*1024)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func readRegularFileLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("skip non-regular file %s", path)
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

func isSystemBinaryPath(exe string) bool {
	for _, p := range []string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/local/bin/", "/usr/local/sbin/"} {
		if strings.HasPrefix(exe, p) {
			return true
		}
	}
	return false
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

type procEntry struct {
	pid     string
	comm    string
	cmdline string
}

// snapshotProcs reads numeric PID directories under procRoot once, skipping watchd's own PID.
func snapshotProcs(procRoot string) []procEntry {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil
	}
	myPID := strconv.Itoa(os.Getpid())
	out := make([]procEntry, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() || !isDigits(e.Name()) {
			continue
		}
		pid := e.Name()
		if pid == myPID {
			continue
		}
		commB, err := os.ReadFile(filepath.Join(procRoot, pid, "comm"))
		if err != nil {
			continue
		}
		comm := strings.TrimSpace(string(commB))
		cmdB, _ := os.ReadFile(filepath.Join(procRoot, pid, "cmdline"))
		cmdline := strings.TrimSpace(strings.ReplaceAll(string(cmdB), "\x00", " "))
		out = append(out, procEntry{pid: pid, comm: comm, cmdline: cmdline})
	}
	return out
}

// walkProcs iterates numeric PID directories under procRoot, skipping only watchd's own PID,
// and invokes fn with the PID, trimmed comm, and NUL-normalized cmdline.
func walkProcs(procRoot string, fn func(pid, comm, cmdline string)) {
	for _, p := range snapshotProcs(procRoot) {
		fn(p.pid, p.comm, p.cmdline)
	}
}
