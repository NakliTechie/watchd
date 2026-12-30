package feeds

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/atrium-solutions/watchd/internal/rules"
)

// SigmaImportResult summarizes a Sigma YAML -> watchd RuleBundle conversion.
type SigmaImportResult struct {
	Bundle      rules.RuleBundle
	Converted   int
	Skipped     int
	Warnings    []string
	BundleSHA   string
	BundleBytes []byte
}

type parsedSigmaDoc struct {
	Title      string
	ID         string
	Level      string
	Product    string
	Category   string
	Service    string
	Condition  string
	Selections map[string][]sigmaFieldClause
}

type sigmaFieldClause struct {
	Field     string
	Modifiers []string
	Values    []string
}

// ImportSigmaPath walks a single Sigma .yml/.yaml file or directory and compiles supported
// Linux/webserver/SSH/syslog Sigma rules into a watchd RuleBundle JSON.
func ImportSigmaPath(inPath string) (*SigmaImportResult, error) {
	info, err := os.Stat(inPath)
	if err != nil {
		return nil, err
	}
	var files []string
	if !info.IsDir() {
		files = []string{inPath}
	} else {
		err = filepath.WalkDir(inPath, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if d.IsDir() {
				return nil
			}
			low := strings.ToLower(d.Name())
			if strings.HasSuffix(low, ".yml") || strings.HasSuffix(low, ".yaml") {
				files = append(files, p)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(files)

	res := &SigmaImportResult{}
	var compiled []rules.RegexRuleDef
	seenIDs := make(map[string]bool)

	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			res.Skipped++
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s: read error: %v", f, err))
			continue
		}
		// A single Sigma YAML file may contain multiple documents separated by "---"
		docs := splitYAMLDocs(string(b))
		for idx, rawDoc := range docs {
			doc := parseMinimalSigmaYAML(rawDoc)
			if doc.Title == "" && len(doc.Selections) == 0 {
				continue
			}
			ruleDef, skipReason := sigmaDocToWatchdRule(doc, filepath.Base(f), idx)
			if skipReason != "" {
				res.Skipped++
				res.Warnings = append(res.Warnings, fmt.Sprintf("%s: skipped (%s)", filepath.Base(f), skipReason))
				continue
			}
			if seenIDs[ruleDef.ID] {
				ruleDef.ID = fmt.Sprintf("%s-%d", ruleDef.ID, len(compiled)+1)
			}
			seenIDs[ruleDef.ID] = true
			compiled = append(compiled, ruleDef)
			res.Converted++
		}
	}

	if res.Converted == 0 {
		return nil, fmt.Errorf("no supported Sigma rules converted from %s (skipped=%d)", inPath, res.Skipped)
	}

	res.Bundle = rules.RuleBundle{
		Version:    "sigma-" + time.Now().UTC().Format("20060102"),
		RegexRules: compiled,
	}
	raw, err := json.MarshalIndent(res.Bundle, "", "  ")
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	res.BundleSHA = hex.EncodeToString(sum[:])
	res.BundleBytes = raw
	return res, nil
}

func splitYAMLDocs(s string) []string {
	var docs []string
	var cur []string
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(line) == "---" {
			if len(cur) > 0 {
				docs = append(docs, strings.Join(cur, "\n"))
				cur = nil
			}
			continue
		}
		cur = append(cur, line)
	}
	if len(cur) > 0 {
		docs = append(docs, strings.Join(cur, "\n"))
	}
	return docs
}

// parseMinimalSigmaYAML parses the standard Sigma YAML subset (title, id, level, logsource, detection)
// using pure Go stdlib with zero third-party YAML dependencies.
func parseMinimalSigmaYAML(raw string) parsedSigmaDoc {
	doc := parsedSigmaDoc{
		Selections: make(map[string][]sigmaFieldClause),
	}
	section := ""
	curSel := ""
	var curClause *sigmaFieldClause

	flushClause := func() {
		if curSel != "" && curClause != nil && len(curClause.Values) > 0 {
			doc.Selections[curSel] = append(doc.Selections[curSel], *curClause)
		}
		curClause = nil
	}

	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))

		if indent == 0 {
			flushClause()
			curSel = ""
			k, v, ok := splitYAMLKV(trimmed)
			if !ok {
				continue
			}
			switch k {
			case "title":
				doc.Title = unquoteYAML(v)
				section = ""
			case "id":
				doc.ID = unquoteYAML(v)
				section = ""
			case "level":
				doc.Level = strings.ToLower(unquoteYAML(v))
				section = ""
			case "logsource":
				section = "logsource"
			case "detection":
				section = "detection"
			default:
				section = k
			}
			continue
		}

		if section == "logsource" {
			k, v, ok := splitYAMLKV(trimmed)
			if !ok {
				continue
			}
			switch k {
			case "product":
				doc.Product = strings.ToLower(unquoteYAML(v))
			case "category":
				doc.Category = strings.ToLower(unquoteYAML(v))
			case "service":
				doc.Service = strings.ToLower(unquoteYAML(v))
			}
			continue
		}

		if section == "detection" {
			if indent == 2 {
				flushClause()
				k, v, ok := splitYAMLKV(trimmed)
				if !ok {
					continue
				}
				if k == "condition" {
					doc.Condition = unquoteYAML(v)
					curSel = ""
				} else {
					curSel = k
				}
				continue
			}
			if curSel == "" {
				continue
			}
			// List item under current field clause
			if strings.HasPrefix(trimmed, "- ") {
				val := unquoteYAML(strings.TrimSpace(trimmed[2:]))
				if curClause != nil && val != "" {
					curClause.Values = append(curClause.Values, val)
				}
				continue
			}
			// Field key: value (or Field key: followed by list items)
			k, v, ok := splitYAMLKV(trimmed)
			if !ok {
				continue
			}
			flushClause()
			parts := strings.Split(k, "|")
			fc := sigmaFieldClause{
				Field:     parts[0],
				Modifiers: parts[1:],
			}
			if val := unquoteYAML(v); val != "" {
				fc.Values = append(fc.Values, val)
			}
			curClause = &fc
		}
	}
	flushClause()
	return doc
}

func splitYAMLKV(s string) (string, string, bool) {
	idx := strings.IndexByte(s, ':')
	if idx <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(s[:idx]), strings.TrimSpace(s[idx+1:]), true
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"')) {
		return s[1 : len(s)-1]
	}
	return s
}

func sigmaDocToWatchdRule(doc parsedSigmaDoc, filename string, idx int) (rules.RegexRuleDef, string) {
	// Skip non-watchd platforms (Windows, Okta, Azure, GCP, M365) cleanly
	switch doc.Product {
	case "windows", "macos", "okta", "azure", "gcp", "m365", "aws", "github":
		return rules.RegexRuleDef{}, "unsupported product " + doc.Product
	}
	if strings.Contains(strings.ToLower(doc.Condition), "correlation") || doc.Condition == "" {
		return rules.RegexRuleDef{}, "missing or correlation-only condition"
	}

	logType := "any"
	switch {
	case doc.Category == "webserver" || doc.Service == "nginx" || doc.Service == "apache":
		logType = "nginx_access"
	case doc.Service == "sshd" || doc.Service == "auth":
		logType = "ssh_auth"
	case doc.Service == "syslog" || doc.Service == "kernel":
		logType = "syslog"
	}

	sev := "P1"
	switch doc.Level {
	case "critical", "high":
		sev = "P0"
	case "medium":
		sev = "P1"
	case "low", "informational":
		sev = "P2"
	}

	// Collect positive selections (ignore filter_* blocks)
	var selNames []string
	for name := range doc.Selections {
		if strings.HasPrefix(strings.ToLower(name), "filter") {
			continue
		}
		selNames = append(selNames, name)
	}
	sort.Strings(selNames)

	var patterns []string
	for _, name := range selNames {
		for _, fc := range doc.Selections[name] {
			isRegex := false
			for _, mod := range fc.Modifiers {
				if mod == "re" {
					isRegex = true
				}
			}
			for _, v := range fc.Values {
				if len(v) < 6 {
					continue // reject overly short patterns that cause false positives
				}
				if isRegex {
					if _, err := regexp.Compile(v); err == nil {
						patterns = append(patterns, "(?:"+v+")")
					}
				} else {
					patterns = append(patterns, regexp.QuoteMeta(v))
				}
			}
		}
	}
	if len(patterns) == 0 {
		return rules.RegexRuleDef{}, "no usable patterns (>= 6 chars)"
	}

	combined := "(?i)(?:" + strings.Join(patterns, "|") + ")"
	if _, err := regexp.Compile(combined); err != nil {
		return rules.RegexRuleDef{}, "regex compile error: " + err.Error()
	}

	id := "SIGMA-" + sanitizeRuleID(doc.ID)
	if doc.ID == "" {
		base := strings.TrimSuffix(filename, filepath.Ext(filename))
		id = fmt.Sprintf("SIGMA-%s-%d", sanitizeRuleID(base), idx+1)
	}
	title := doc.Title
	if title == "" {
		title = id
	}

	return rules.RegexRuleDef{
		ID:       id,
		Severity: sev,
		Title:    title,
		LogType:  logType,
		Pattern:  combined,
	}, ""
}

func sanitizeRuleID(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 32; i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}
