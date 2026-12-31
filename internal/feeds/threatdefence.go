package feeds

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/atrium-solutions/watchd/internal/rules"
)

const DefaultThreatDefenceBaseURL = "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main"

type SyncResult struct {
	Bundle      rules.RuleBundle
	IPCount     int
	UACount     int
	BundleSHA   string
	BundleBytes []byte
	Warnings    []string
}

// SyncThreatDefence fetches MIT-licensed ThreatDefence/agentic-attack-detections IOC feeds
// (feeds/ipv4.txt, feeds/user_agents.txt, exposure/artex-proxy-pool.csv) and builds a watchd RuleBundle.
func SyncThreatDefence(ctx context.Context, baseURL string) (*SyncResult, error) {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = DefaultThreatDefenceBaseURL
	}
	baseURL = strings.TrimRight(baseURL, "/")
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "https" && !(u.Scheme == "http" && isLocalHost(u.Host))) {
		return nil, fmt.Errorf("base-url must use https (got %q)", baseURL)
	}
	client := &http.Client{Timeout: 20 * time.Second}

	const maxFeedBytes = 10 * 1024 * 1024
	fetch := func(rel string) (string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/"+rel, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("User-Agent", "watchd-feed-sync/1.0")
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("%s returned HTTP %d", rel, resp.StatusCode)
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, maxFeedBytes+1))
		if err != nil {
			return "", err
		}
		if len(b) > maxFeedBytes {
			return "", fmt.Errorf("%s exceeded max size of %d bytes", rel, maxFeedBytes)
		}
		return string(b), nil
	}

	ipv4Txt, err := fetch("feeds/ipv4.txt")
	if err != nil {
		return nil, err
	}
	uaTxt, err := fetch("feeds/user_agents.txt")
	if err != nil {
		return nil, err
	}
	var warnings []string
	proxyCSV, proxyErr := fetch("exposure/artex-proxy-pool.csv")
	if proxyErr != nil {
		warnings = append(warnings, fmt.Sprintf("optional exposure/artex-proxy-pool.csv skipped: %v", proxyErr))
	}

	res, err := BuildThreatDefenceBundle(ipv4Txt, uaTxt, proxyCSV)
	if err != nil {
		return nil, err
	}
	res.Warnings = warnings
	return res, nil
}

// BuildThreatDefenceBundle parses raw feed text into a deduplicated, validated watchd RuleBundle.
func BuildThreatDefenceBundle(ipv4Txt, uaTxt, proxyCSV string) (*SyncResult, error) {
	ipSet := make(map[string]bool)
	addIP := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || strings.HasPrefix(s, "#") {
			return
		}
		if ip := net.ParseIP(s); ip != nil && ip.To4() != nil {
			if !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() {
				ipSet[ip.String()] = true
			}
		}
	}

	sc := bufio.NewScanner(strings.NewReader(ipv4Txt))
	for sc.Scan() {
		addIP(sc.Text())
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan ipv4 feed: %w", err)
	}
	if proxyCSV != "" {
		r := csv.NewReader(strings.NewReader(proxyCSV))
		r.FieldsPerRecord = -1
		rows, err := r.ReadAll()
		if err != nil {
			return nil, fmt.Errorf("parse proxy pool csv: %w", err)
		}
		if len(rows) > 0 {
			ipCol := findCSVIPColumn(rows[0])
			if ipCol < 0 {
				return nil, fmt.Errorf("proxy pool csv missing recognized IP header column (got %v)", rows[0])
			}
			for _, row := range rows[1:] {
				if ipCol < len(row) {
					addIP(row[ipCol])
				}
			}
		}
	}

	uaSet := make(map[string]bool)
	scUA := bufio.NewScanner(strings.NewReader(uaTxt))
	for scUA.Scan() {
		u := strings.TrimSpace(scUA.Text())
		if u == "" || strings.HasPrefix(u, "#") || len(u) < 6 || len(u) > 160 {
			continue
		}
		uaSet[u] = true
	}
	if err := scUA.Err(); err != nil {
		return nil, fmt.Errorf("scan user_agents feed: %w", err)
	}
	if len(ipSet) == 0 && len(uaSet) == 0 {
		return nil, fmt.Errorf("feeds contained zero valid indicators; refusing to overwrite bundle")
	}

	ips := make([]string, 0, len(ipSet))
	for ip := range ipSet {
		ips = append(ips, ip)
	}
	sort.Strings(ips)

	uas := make([]string, 0, len(uaSet))
	for u := range uaSet {
		uas = append(uas, u)
	}
	sort.Strings(uas)

	var regexRules []rules.RegexRuleDef
	// Chunk UAs into compact alternated regexes (max 40 per rule) so rules.d stays fast and bounded.
	const chunkSize = 40
	for i := 0; i < len(uas); i += chunkSize {
		end := i + chunkSize
		if end > len(uas) {
			end = len(uas)
		}
		escaped := make([]string, 0, end-i)
		for _, u := range uas[i:end] {
			escaped = append(escaped, regexp.QuoteMeta(u))
		}
		pat := "(?i)(?:" + strings.Join(escaped, "|") + ")"
		if _, err := regexp.Compile(pat); err != nil {
			continue
		}
		regexRules = append(regexRules, rules.RegexRuleDef{
			ID:         fmt.Sprintf("TD-AGENT-UA-%02d", (i/chunkSize)+1),
			Severity:   "P1",
			Title:      "Known Agentic Attack Framework User-Agent (ThreatDefence Feed)",
			LogType:    "any",
			Pattern:    pat,
			MatchField: "user_agent",
			FeedSource: "threatdefence",
		})
	}

	bundle := rules.RuleBundle{
		Version:     "threatdefence-" + time.Now().UTC().Format("20060102"),
		AttackerIPs: ips,
		RegexRules:  regexRules,
	}
	raw, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	return &SyncResult{
		Bundle:      bundle,
		IPCount:     len(ips),
		UACount:     len(uas),
		BundleSHA:   hex.EncodeToString(sum[:]),
		BundleBytes: raw,
	}, nil
}

// DecoySet holds a per-install randomized honey .env payload and the canary keys to register in watchd.
type DecoySet struct {
	EnvContent string
	CanaryKeys []string
}

// GenerateDecoyEnv creates a unique-per-install decoy .env file whose synthetic keys have no human use
// and trigger watchd's canary_keys alert if an attacking agent reads and replays them.
func GenerateDecoyEnv() (*DecoySet, error) {
	randHex := func(nBytes int) (string, error) {
		b := make([]byte, nBytes)
		if _, err := rand.Read(b); err != nil {
			return "", err
		}
		return hex.EncodeToString(b), nil
	}
	apiSuffix, err := randHex(12)
	if err != nil {
		return nil, err
	}
	smtpSuffix, err := randHex(10)
	if err != nil {
		return nil, err
	}
	bucketTag, err := randHex(4)
	if err != nil {
		return nil, err
	}

	apiKey := "sk_live_" + apiSuffix
	smtpPass := "mail_" + smtpSuffix
	content := fmt.Sprintf(
		"# Legacy staging archive config\n"+
			"INTERNAL_API_KEY=%s\n"+
			"BACKUP_SMTP_PASSWORD=%s\n"+
			"ARCHIVE_BUCKET=internal-archive-%s\n",
		apiKey, smtpPass, bucketTag,
	)
	return &DecoySet{
		EnvContent: content,
		CanaryKeys: []string{apiKey, smtpPass},
	}, nil
}

func findCSVIPColumn(header []string) int {
	for i, col := range header {
		switch strings.ToLower(strings.TrimSpace(col)) {
		case "ip", "ip_address", "ipv4", "proxy_ip", "address", "host", "indicator":
			return i
		}
	}
	return -1
}

func isLocalHost(host string) bool {
	h := strings.ToLower(strings.Split(host, ":")[0])
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}
