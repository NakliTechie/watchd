package rules

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/atrium-solutions/watchd/internal/config"
)

// RegexRuleDef defines a hot-reloadable external regex/structured rule in rules.d/*.json.
type RegexRuleDef struct {
	ID         string   `json:"id"`
	Severity   string   `json:"severity"`              // P0, P1, P2
	Title      string   `json:"title"`
	LogType    string   `json:"log_type"`              // "http_json", "nginx_access", "sql_errorlog", "audit_delim", "audit_csv", "mysql_slow", "smtp", "ssh_auth", "syslog", "any"
	Pattern    string   `json:"pattern"`               // primary RE2 pattern (must match)
	MatchAll   []string `json:"match_all,omitempty"`   // optional additional RE2 patterns that must all match (Sigma AND)
	Exclude    []string `json:"exclude,omitempty"`     // optional RE2 patterns that must NOT match (Sigma NOT / filter)
	MatchField string   `json:"match_field,omitempty"` // optional parsed field target (e.g. "user_agent")
	FeedSource string   `json:"feed_source,omitempty"` // optional feed provenance (e.g. "threatdefence", "sigma")
}

// RuleBundle is the JSON schema for rules.d/*.json and remote HTTPS/GCS/S3 bundles.
type RuleBundle struct {
	Version          string         `json:"version"`
	RegexRules       []RegexRuleDef `json:"regex_rules"`
	AttackerIPs      []string       `json:"attacker_ips"`
	PlantedKeys      []string       `json:"planted_keys"`
	LeakedKeys       []string       `json:"leaked_internal_keys"`
	CanaryKeys       []string       `json:"canary_keys"`
	Tier0Accounts    []string       `json:"tier0_accounts"`
	SensitiveDomains []string       `json:"sensitive_domains"`
	CampaignPatterns []string       `json:"campaign_patterns"`
	RogueUsers       []string       `json:"rogue_users"`
	AllowlistIPs     []string       `json:"allowlist_ips"`
	AllowlistCIDRs   []string       `json:"allowlist_cidrs"`
}

type CompiledRegexRule struct {
	Def      RegexRuleDef
	Re       *regexp.Regexp
	MatchAll []*regexp.Regexp
	Exclude  []*regexp.Regexp
}

// CompiledBundle is an immutable, pre-compiled snapshot swapped atomically on reload.
type CompiledBundle struct {
	Version          string
	LoadedAt         time.Time
	SourceCount      int
	RegexRules       []CompiledRegexRule
	byLogType        map[string][]CompiledRegexRule
	preFilter        map[string]*regexp.Regexp
	AttackerIPs      map[string]bool
	PlantedKeys      map[string]bool
	LeakedKeys       map[string]bool
	CanaryKeys       map[string]bool
	Tier0Accounts    map[string]bool
	SensitiveDomains []string
	CampaignPatterns []*regexp.Regexp
	RogueUsers       map[string]bool
	AllowIPs         map[string]bool
	AllowCIDRs       []*net.IPNet
}

func EmptyBundle() *CompiledBundle {
	return &CompiledBundle{
		Version:       "builtin",
		LoadedAt:      time.Now().UTC(),
		AttackerIPs:   map[string]bool{},
		PlantedKeys:   map[string]bool{},
		LeakedKeys:    map[string]bool{},
		CanaryKeys:    map[string]bool{},
		Tier0Accounts: map[string]bool{},
		RogueUsers:    map[string]bool{},
		AllowIPs:      map[string]bool{},
	}
}

// MergeBundles combines two immutable CompiledBundles without mutating either input.
func MergeBundles(a, b *CompiledBundle) *CompiledBundle {
	out := EmptyBundle()
	for _, src := range []*CompiledBundle{a, b} {
		if src == nil {
			continue
		}
		if src.Version != "" && src.Version != "builtin" {
			out.Version = src.Version
		}
		out.SourceCount += src.SourceCount
		out.RegexRules = append(out.RegexRules, src.RegexRules...)
		for k := range src.AttackerIPs {
			out.AttackerIPs[k] = true
		}
		for k := range src.PlantedKeys {
			out.PlantedKeys[k] = true
		}
		for k := range src.LeakedKeys {
			out.LeakedKeys[k] = true
		}
		for k := range src.CanaryKeys {
			out.CanaryKeys[k] = true
		}
		for k := range src.Tier0Accounts {
			out.Tier0Accounts[k] = true
		}
		out.SensitiveDomains = append(out.SensitiveDomains, src.SensitiveDomains...)
		out.CampaignPatterns = append(out.CampaignPatterns, src.CampaignPatterns...)
		for k := range src.RogueUsers {
			out.RogueUsers[k] = true
		}
		for k := range src.AllowIPs {
			out.AllowIPs[k] = true
		}
		out.AllowCIDRs = append(out.AllowCIDRs, src.AllowCIDRs...)
	}
	out.buildRegexIndexes()
	return out
}

// buildRegexIndexes groups custom regex rules by log_type (merging "any" rules) and compiles
// a single combined RE2 pre-filter per log_type for full-line rules so clean log lines pay O(1) regex pass.
func (cb *CompiledBundle) buildRegexIndexes() {
	if len(cb.RegexRules) == 0 {
		return
	}
	knownTypes := []string{"nginx_access", "http_json", "audit_delim", "audit_csv", "sql_errorlog", "mysql_slow", "smtp", "ssh_auth", "syslog", "any"}
	cb.byLogType = make(map[string][]CompiledRegexRule, len(knownTypes))
	cb.preFilter = make(map[string]*regexp.Regexp, len(knownTypes))

	for _, lt := range knownTypes {
		var list []CompiledRegexRule
		var pats []string
		hasFieldScoped := false
		for _, cr := range cb.RegexRules {
			if cr.Def.LogType == "any" || cr.Def.LogType == lt {
				list = append(list, cr)
				if cr.Def.MatchField != "" {
					hasFieldScoped = true
				}
				pats = append(pats, "(?:"+cr.Def.Pattern+")")
			}
		}
		if len(list) == 0 {
			continue
		}
		cb.byLogType[lt] = list
		if len(list) > 1 && !hasFieldScoped {
			if comb, err := regexp.Compile(strings.Join(pats, "|")); err == nil {
				cb.preFilter[lt] = comb
			}
		}
	}
}

// SanitizeURL strips credentials and query parameters from a URL before logging or alerting.
func SanitizeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid-url>"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

// sanitizeURLError strips credentials and query strings from any *url.Error in err's chain
// so signed URLs (S3/GCS tokens, SAS tokens, basic auth) never leak into alerts or status files.
func sanitizeURLError(err error) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s %q: %w", ue.Op, SanitizeURL(ue.URL), sanitizeURLError(ue.Err))
	}
	return err
}

// LoadAndCompileDir validates and compiles all *.json files in dir.
// If dir is explicitly set and does not exist, or ANY file has invalid JSON/regex/schema,
// an error is returned and nothing is swapped.
func LoadAndCompileDir(dir string) (*CompiledBundle, error) {
	cb := EmptyBundle()
	if dir == "" {
		return cb, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read rules dir %q: %w", dir, err)
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			files = append(files, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(files)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", f, err)
		}
		if err := mergeBundleJSON(cb, b, f); err != nil {
			return nil, err
		}
		cb.SourceCount++
	}
	cb.buildRegexIndexes()
	return cb, nil
}

// FetchAndCompileURL downloads an HTTPS/GCS/S3 JSON bundle, verifies optional SHA-256, and compiles it.
func FetchAndCompileURL(ctx context.Context, rawURL, expectedSHA256 string) (*CompiledBundle, error) {
	safeURL := SanitizeURL(rawURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("bundle request %s: %w", safeURL, sanitizeURLError(err))
	}
	c := &http.Client{Timeout: 10 * time.Second}
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("bundle fetch %s: %w", safeURL, sanitizeURLError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("bundle fetch %s HTTP %d", safeURL, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 10*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("bundle read %s: %w", safeURL, sanitizeURLError(err))
	}
	if expectedSHA256 != "" {
		sum := sha256.Sum256(data)
		got := hex.EncodeToString(sum[:])
		if !strings.EqualFold(got, strings.TrimSpace(expectedSHA256)) {
			return nil, fmt.Errorf("bundle sha256 mismatch: got %s want %s", got, expectedSHA256)
		}
	}
	cb := EmptyBundle()
	if err := mergeBundleJSON(cb, data, safeURL); err != nil {
		return nil, err
	}
	cb.SourceCount = 1
	cb.buildRegexIndexes()
	return cb, nil
}

func mergeBundleJSON(cb *CompiledBundle, data []byte, src string) error {
	var rb RuleBundle
	if err := json.Unmarshal(data, &rb); err != nil {
		return fmt.Errorf("invalid JSON in %s: %w", src, err)
	}
	if rb.Version != "" {
		cb.Version = rb.Version
	}
	for _, r := range rb.RegexRules {
		r.ID = strings.TrimSpace(r.ID)
		r.Severity = strings.TrimSpace(r.Severity)
		r.LogType = strings.TrimSpace(r.LogType)
		r.MatchField = strings.TrimSpace(r.MatchField)
		r.FeedSource = strings.TrimSpace(r.FeedSource)
		if r.ID == "" || r.Pattern == "" {
			return fmt.Errorf("rule in %s missing id or pattern", src)
		}
		if r.Severity == "" {
			r.Severity = "P1"
		} else if !config.IsValidSeverity(r.Severity) {
			return fmt.Errorf("invalid severity %q in %s rule %s (want P0, P1, or P2)", r.Severity, src, r.ID)
		}
		if r.LogType == "" {
			r.LogType = "any"
		} else if r.LogType != "any" && !config.IsValidLogType(r.LogType) {
			return fmt.Errorf("invalid log_type %q in %s rule %s", r.LogType, src, r.ID)
		}
		if r.MatchField != "" && r.MatchField != "user_agent" {
			return fmt.Errorf("invalid match_field %q in %s rule %s (want empty or user_agent)", r.MatchField, src, r.ID)
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return fmt.Errorf("invalid regex in %s rule %s field pattern: %w", src, r.ID, err)
		}
		var matchAll []*regexp.Regexp
		for i, mp := range r.MatchAll {
			mre, err := regexp.Compile(mp)
			if err != nil {
				return fmt.Errorf("invalid regex in %s rule %s field match_all[%d]: %w", src, r.ID, i, err)
			}
			matchAll = append(matchAll, mre)
		}
		var exclude []*regexp.Regexp
		for i, ep := range r.Exclude {
			ere, err := regexp.Compile(ep)
			if err != nil {
				return fmt.Errorf("invalid regex in %s rule %s field exclude[%d]: %w", src, r.ID, i, err)
			}
			exclude = append(exclude, ere)
		}
		cb.RegexRules = append(cb.RegexRules, CompiledRegexRule{
			Def:      r,
			Re:       re,
			MatchAll: matchAll,
			Exclude:  exclude,
		})
	}
	for _, ip := range rb.AttackerIPs {
		if s := strings.TrimSpace(ip); s != "" {
			cb.AttackerIPs[s] = true
		}
	}
	for _, k := range rb.PlantedKeys {
		if s := strings.TrimSpace(k); s != "" {
			cb.PlantedKeys[s] = true
		}
	}
	for _, k := range rb.LeakedKeys {
		if s := strings.TrimSpace(k); s != "" {
			cb.LeakedKeys[s] = true
		}
	}
	for _, k := range rb.CanaryKeys {
		if s := strings.TrimSpace(k); s != "" {
			cb.CanaryKeys[s] = true
		}
	}
	for _, a := range rb.Tier0Accounts {
		if s := strings.TrimSpace(a); s != "" {
			cb.Tier0Accounts[s] = true
		}
	}
	for _, d := range rb.SensitiveDomains {
		if s := strings.ToLower(strings.TrimSpace(d)); s != "" {
			cb.SensitiveDomains = append(cb.SensitiveDomains, s)
		}
	}
	for _, p := range rb.CampaignPatterns {
		if s := strings.TrimSpace(p); s != "" {
			re, err := regexp.Compile(s)
			if err != nil {
				return fmt.Errorf("invalid campaign pattern %q in %s: %w", s, src, err)
			}
			cb.CampaignPatterns = append(cb.CampaignPatterns, re)
		}
	}
	for _, u := range rb.RogueUsers {
		if s := strings.ToLower(strings.TrimSpace(u)); s != "" {
			cb.RogueUsers[s] = true
		}
	}
	for _, ip := range rb.AllowlistIPs {
		if s := strings.TrimSpace(ip); s != "" {
			if net.ParseIP(s) == nil {
				return fmt.Errorf("invalid allowlist_ips entry %q in %s", s, src)
			}
			cb.AllowIPs[s] = true
		}
	}
	for _, cidr := range rb.AllowlistCIDRs {
		_, ipnet, err := net.ParseCIDR(strings.TrimSpace(cidr))
		if err != nil {
			return fmt.Errorf("invalid CIDR %q in %s: %w", cidr, src, err)
		}
		cb.AllowCIDRs = append(cb.AllowCIDRs, ipnet)
	}
	return nil
}

// dirFingerprint returns a quick string of filename+mtime+size for all *.json in dir.
func dirFingerprint(dir string) string {
	if dir == "" {
		return ""
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	var parts []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			continue
		}
		if info, err := e.Info(); err == nil {
			parts = append(parts, fmt.Sprintf("%s:%d:%d", e.Name(), info.ModTime().UnixNano(), info.Size()))
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, "|")
}
