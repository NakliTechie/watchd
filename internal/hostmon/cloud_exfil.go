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

// Cloud-agnostic BYO-key cloud-storage exfiltration patterns (HOST-19..21):
// covers AWS S3, GCP GCS, Azure Blob, Cloudflare R2, Backblaze B2, Wasabi, DigitalOcean Spaces, MinIO.
var (
	// HOST-19: data transfer to cloud object storage
	reCloudUploadCmd = regexp.MustCompile(`(?i)(?:\baws\s+s3\s+(?:cp|sync|mv)\b|\bgsutil\s+(?:-m\s+)?(?:cp|rsync|mv)\b|\bgcloud\s+storage\s+(?:cp|rsync|mv)\b|\bazcopy\s+(?:copy|cp|sync)\b|\baz\s+storage\s+blob\s+upload\b|\brclone\s+(?:copy|sync|move)\b|\bs3cmd\s+(?:put|sync)\b|\bmc\s+(?:cp|mirror)\b)`)
	reCurlCloudPut   = regexp.MustCompile(`(?i)\bcurl\b.*(?:-T\b|--upload-file\b|-X\s*PUT\b).*(?:amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net|r2\.cloudflarestorage\.com|backblazeb2\.com|wasabisys\.com|digitaloceanspaces\.com)`)

	// HOST-20: cloud CLI download/install on a production host
	reCloudCLIInstall = regexp.MustCompile(`(?i)(?:awscli\.amazonaws\.com|(?:pip3?|apt(?:-get)?|yum|dnf|apk)\s+install\b[^\n]*\b(?:awscli|awscliv2|rclone|s3cmd|gsutil|azcopy|azure-cli|b2)\b|rclone\.org/install\.sh)`)

	// HOST-21: static AWS IAM user key (AKIA) vs temporary instance-role token (ASIA)
	reStaticAKIAKey = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
)

var (
	cloudCLIComms = map[string]bool{
		"aws":    true,
		"gcloud": true,
		"gsutil": true,
		"az":     true,
		"azcopy": true,
		"rclone": true,
		"s3cmd":  true,
		"mc":     true,
		"b2":     true,
		"oci":    true,
	}
	nonSystemExePrefixes = []string{
		"/tmp/",
		"/var/tmp/",
		"/dev/shm/",
		"/home/",
		"/root/",
	}
	foreignCloudEnvPrefixes = []string{
		"GOOGLE_APPLICATION_CREDENTIALS=",
		"AZURE_CLIENT_SECRET=",
		"AZURE_STORAGE_KEY=",
		"AZURE_STORAGE_SAS_TOKEN=",
	}
)

// ScanCloudExfilProcs walks procRoot (/proc) and applies HOST-19 (data move), HOST-20 (CLI install/drop),
// and HOST-21 (foreign cloud keys in process environ).
func (m *Monitor) ScanCloudExfilProcs(procRoot string) {
	m.scanCloudExfilProcsSnap(procRoot, snapshotProcs(procRoot))
}

func (m *Monitor) scanCloudExfilProcsSnap(procRoot string, snap []procEntry) {
	for _, p := range snap {
		exe, _ := os.Readlink(filepath.Join(procRoot, p.pid, "exe"))
		envB, _ := os.ReadFile(filepath.Join(procRoot, p.pid, "environ"))
		m.EvaluateCloudExfilProcess(p.pid, p.comm, p.cmdline, exe, string(envB))
	}
}

// EvaluateCloudExfilProcess evaluates a single process against HOST-19, HOST-20, and HOST-21.
func (m *Monitor) EvaluateCloudExfilProcess(pid, comm, cmdline, exePath, rawEnviron string) {
	baseComm := strings.ToLower(filepath.Base(strings.TrimSpace(comm)))
	meta := map[string]string{
		"asset": "proc:" + baseComm,
		"pid":   pid,
	}

	// HOST-19: Cloud storage exfiltration command targeting an unallowlisted remote destination
	if isCloudUploadToUnallowlistedDest(cmdline, m.cfg.AllowedCloudBuckets) {
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-19",
			Severity: "P0",
			Title:    "Cloud Object-Storage Exfiltration Command Detected",
			Details:  fmt.Sprintf("pid=%s comm=%s invoked cloud upload to unallowlisted bucket/endpoint", pid, baseComm),
			DedupKey: "cloud-exfil|" + baseComm + "|" + pid,
			Meta:     meta,
		})
	}

	// HOST-20: Cloud CLI installation or execution from non-system path (/tmp, /var/tmp, /dev/shm, /home, /root)
	cliDrop := false
	if reCloudCLIInstall.MatchString(cmdline) {
		cliDrop = true
	} else if cloudCLIComms[baseComm] && exePath != "" {
		for _, pref := range nonSystemExePrefixes {
			if strings.HasPrefix(exePath, pref) {
				cliDrop = true
				break
			}
		}
	}
	if cliDrop {
		m.disp.Emit(alert.Event{
			RuleID:   "HOST-20",
			Severity: "P0",
			Title:    "Unauthorized Cloud CLI Installation or Non-System Execution",
			Details:  fmt.Sprintf("pid=%s comm=%s exe=%q matched cloud CLI install/drop pattern", pid, baseComm, exePath),
			DedupKey: "cloud-cli-drop|" + baseComm + "|" + pid,
			Meta:     meta,
		})
	}

	// HOST-21 (environ): Static foreign cloud credentials injected into a cloud/transfer process environment
	isTransferProc := cloudCLIComms[baseComm] || baseComm == "curl" || strings.Contains(baseComm, "python")
	if isTransferProc && rawEnviron != "" {
		for _, kv := range strings.Split(rawEnviron, "\x00") {
			if strings.HasPrefix(kv, "AWS_ACCESS_KEY_ID=") && reStaticAKIAKey.MatchString(kv) {
				m.disp.Emit(alert.Event{
					RuleID:   "HOST-21",
					Severity: "P0",
					Title:    "Static AWS User Key (AKIA) Injected Into Transfer Process Environment",
					Details:  fmt.Sprintf("pid=%s comm=%s carries static AWS_ACCESS_KEY_ID=AKIA* (not temporary instance-role ASIA*)", pid, baseComm),
					DedupKey: "cloud-env-akia|" + baseComm + "|" + pid,
					Meta:     meta,
				})
				break
			}
			matchedForeign := false
			for _, pref := range foreignCloudEnvPrefixes {
				if strings.HasPrefix(kv, pref) && len(kv) > len(pref) {
					m.disp.Emit(alert.Event{
						RuleID:   "HOST-21",
						Severity: "P0",
						Title:    "External Cloud Credential Variable Injected Into Transfer Process",
						Details:  fmt.Sprintf("pid=%s comm=%s carries %s in /proc/environ", pid, baseComm, strings.TrimSuffix(pref, "=")),
						DedupKey: "cloud-env-cred|" + baseComm + "|" + pid,
						Meta:     meta,
					})
					matchedForeign = true
					break
				}
			}
			if matchedForeign {
				break
			}
		}
	}
}

// ScanCloudCredFiles implements HOST-21 (disk): watches AWS/GCP/Azure/rclone/s3cmd/mc credential files
// for post-baseline creation/modification or static AKIA keys.
func (m *Monitor) ScanCloudCredFiles(credGlobs []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.integ == nil {
		m.integ = newIntegrityState()
	}
	first := len(m.integ.cloudCredHash) == 0 && !m.integ.initialized
	next := make(map[string]string, len(m.integ.cloudCredHash))

	for _, pat := range credGlobs {
		matches, err := filepath.Glob(pat)
		if err != nil {
			continue
		}
		for _, full := range matches {
			if linfo, lerr := os.Lstat(full); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
				m.disp.Emit(alert.Event{
					RuleID:   "HOST-21",
					Severity: "P0",
					Title:    "Symlink Detected at Local Cloud Credential Path",
					Details:  fmt.Sprintf("path=%s is a symlink (possible FIM bypass)", full),
					DedupKey: "cloud-cred-symlink|" + full,
					Meta:     map[string]string{"asset": "file:" + full},
				})
				continue
			}
			data, err := readRegularFileLimited(full, 2*1024*1024)
			if err != nil {
				if !os.IsNotExist(err) {
					m.unreadableFiles.Add(1)
					if prev, ok := m.integ.cloudCredHash[full]; ok {
						next[full] = prev
					}
				}
				continue
			}
			sum := sha256.Sum256(data)
			h := hex.EncodeToString(sum[:])
			next[full] = h

			if reStaticAKIAKey.Match(data) {
				m.disp.Emit(alert.Event{
					RuleID:   "HOST-21",
					Severity: "P0",
					Title:    "Static AWS Access Key (AKIA) Found in Local Cloud Credential File",
					Details:  fmt.Sprintf("path=%s contains static AKIA key (sha256=%s)", full, h),
					DedupKey: "cloud-cred-akia|" + full + "|" + h,
					Meta:     map[string]string{"asset": "file:" + full},
				})
				continue
			}
			if !first {
				if prev, seen := m.integ.cloudCredHash[full]; !seen || prev != h {
					action := "Created"
					if seen {
						action = "Modified"
					}
					m.disp.Emit(alert.Event{
						RuleID:   "HOST-21",
						Severity: "P0",
						Title:    fmt.Sprintf("Cloud Credential File %s on Host", action),
						Details:  fmt.Sprintf("path=%s new_sha256=%s", full, h),
						DedupKey: "cloud-cred-diff|" + full + "|" + h,
						Meta:     map[string]string{"asset": "file:" + full},
					})
				}
			}
		}
	}
	if !first {
		for prevPath, prevHash := range m.integ.cloudCredHash {
			if _, ok := next[prevPath]; ok {
				continue
			}
			switch classifyMissingFile(prevPath) {
			case fileStateAbsent:
				m.disp.Emit(alert.Event{
					RuleID:   "HOST-21",
					Severity: "P1",
					Title:    "Cloud Credential File Deleted from Host",
					Details:  fmt.Sprintf("path=%s prev_sha256=%s", prevPath, prevHash),
					DedupKey: "cloud-cred-del|" + prevPath,
					Meta:     map[string]string{"asset": "file:" + prevPath},
				})
			case fileStateUnreadable:
				m.unreadableFiles.Add(1)
				next[prevPath] = prevHash
			}
		}
	}
	m.integ.cloudCredHash = next
}

func isCloudUploadToUnallowlistedDest(cmdline string, allowedBuckets []string) bool {
	if reCurlCloudPut.MatchString(cmdline) {
		for _, tok := range strings.Fields(cmdline) {
			if strings.HasPrefix(strings.ToLower(tok), "https://") || strings.HasPrefix(strings.ToLower(tok), "http://") {
				return !matchesAllowedDest(tok, allowedBuckets)
			}
		}
		return true
	}
	if !reCloudUploadCmd.MatchString(cmdline) {
		return false
	}
	// Extract the destination (last non-flag operand) and require it to be a remote cloud target (not a local download path).
	fields := strings.Fields(cmdline)
	dest := ""
	for i := len(fields) - 1; i >= 0; i-- {
		tok := fields[i]
		if !strings.HasPrefix(tok, "-") {
			dest = tok
			break
		}
	}
	if dest == "" || !isRemoteCloudTarget(dest) {
		return false
	}
	return !matchesAllowedDest(dest, allowedBuckets)
}

func isRemoteCloudTarget(tok string) bool {
	low := strings.ToLower(tok)
	for _, pref := range []string{"s3://", "gs://", "https://", "http://", "az://", "abfs://", "wasbs://"} {
		if strings.HasPrefix(low, pref) {
			return true
		}
	}
	// rclone / mc remote syntax: remote:bucket/path (excluding Windows drive letters or local paths starting with /)
	if !strings.HasPrefix(tok, "/") && !strings.HasPrefix(tok, ".") {
		if idx := strings.IndexByte(tok, ':'); idx > 1 {
			return true
		}
	}
	return false
}

func matchesAllowedDest(dest string, allowedBuckets []string) bool {
	if len(allowedBuckets) == 0 {
		return false
	}
	lowDest := strings.ToLower(strings.TrimRight(dest, "/"))
	for _, b := range allowedBuckets {
		b = strings.ToLower(strings.TrimSpace(strings.TrimRight(b, "/")))
		if b == "" {
			continue
		}
		if lowDest == b || strings.HasPrefix(lowDest, b+"/") {
			return true
		}
	}
	return false
}
