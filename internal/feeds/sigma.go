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
	selIndent := 0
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
			selIndent = 0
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
			if selIndent == 0 {
				selIndent = indent
			}
			if indent == selIndent {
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
			// List item under current selection or field clause
			if strings.HasPrefix(trimmed, "- ") {
				item := strings.TrimSpace(trimmed[2:])
				// Handle list-of-maps item like "- Image|endswith: '/nc'"
				if k, v, ok := splitYAMLKV(item); ok && !strings.HasPrefix(item, "'") && !strings.HasPrefix(item, "\"") && !strings.Contains(k, " ") {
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
					continue
				}
				val := unquoteYAML(item)
				if val != "" {
					if curClause == nil {
						curClause = &sigmaFieldClause{Field: "_keyword"}
					}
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
	if len(s) == 0 {
		return ""
	}
	if s[0] == '\'' || s[0] == '"' {
		q := s[0]
		if end := strings.IndexByte(s[1:], q); end >= 0 {
			return s[1 : end+1]
		}
	}
	if idx := strings.Index(s, " #"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	return s
}

var noisyGenericPatterns = map[string]bool{
	"mozilla/5.0":      true,
	"mozilla/4.0":      true,
	"http/1.1":         true,
	"http/1.0":         true,
	"text/html":        true,
	"application/json": true,
	"user-agent":       true,
}

func sigmaDocToWatchdRule(doc parsedSigmaDoc, filename string, idx int) (rules.RegexRuleDef, string) {
	// Skip non-watchd platforms (Windows, Okta, Azure, GCP, M365) cleanly
	switch doc.Product {
	case "windows", "macos", "okta", "azure", "gcp", "m365", "aws", "github":
		return rules.RegexRuleDef{}, "unsupported product " + doc.Product
	}
	cond := strings.TrimSpace(doc.Condition)
	condLow := strings.ToLower(cond)
	if cond == "" || strings.Contains(condLow, "correlation") || strings.Contains(cond, "|") || strings.Contains(condLow, " near ") {
		return rules.RegexRuleDef{}, "unsupported or missing condition: " + cond
	}

	logType := "any"
	switch {
	case doc.Category == "webserver" || doc.Category == "proxy" || doc.Service == "nginx" || doc.Service == "apache":
		logType = "nginx_access"
	case doc.Service == "sshd" || doc.Service == "auth":
		logType = "ssh_auth"
	case doc.Service == "syslog" || doc.Service == "kernel" || doc.Service == "auditd" || doc.Product == "linux":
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

	// Compile each named selection into its constituent AND-clauses.
	selPatterns := make(map[string][]string, len(doc.Selections))
	selReasons := make(map[string]string, len(doc.Selections))
	for name, clauses := range doc.Selections {
		pats, reason := compileSigmaSelection(clauses)
		if reason != "" {
			selReasons[name] = reason
			continue
		}
		selPatterns[name] = pats
	}

	matchAll, exclude, reason := compileSigmaCondition(cond, doc.Selections, selPatterns, selReasons)
	if reason != "" {
		return rules.RegexRuleDef{}, reason
	}
	if len(matchAll) == 0 {
		return rules.RegexRuleDef{}, "no usable positive patterns"
	}
	for _, p := range matchAll {
		if _, err := regexp.Compile(p); err != nil {
			return rules.RegexRuleDef{}, "regex compile error: " + err.Error()
		}
	}
	for _, p := range exclude {
		if _, err := regexp.Compile(p); err != nil {
			return rules.RegexRuleDef{}, "exclude regex compile error: " + err.Error()
		}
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

	def := rules.RegexRuleDef{
		ID:         id,
		Severity:   sev,
		Title:      title,
		LogType:    logType,
		Pattern:    matchAll[0],
		Exclude:    exclude,
		FeedSource: "sigma",
	}
	if len(matchAll) > 1 {
		def.MatchAll = matchAll[1:]
	}
	return def, ""
}

// compileSigmaSelection turns one Sigma selection map/list into ANDed regex clauses.
func compileSigmaSelection(clauses []sigmaFieldClause) ([]string, string) {
	var out []string
	for _, fc := range clauses {
		isRegex := false
		isAll := false
		for _, mod := range fc.Modifiers {
			switch strings.ToLower(mod) {
			case "re":
				isRegex = true
			case "all":
				isAll = true
			case "contains", "startswith", "endswith", "base64", "cased":
				// supported best-effort string matching
			default:
				return nil, "unsupported field modifier: " + mod
			}
		}
		var vals []string
		for _, v := range fc.Values {
			if len(v) < 3 {
				continue
			}
			if noisyGenericPatterns[strings.ToLower(strings.TrimSpace(v))] {
				continue
			}
			if isRegex {
				if _, err := regexp.Compile(v); err != nil {
					return nil, "invalid regex in selection: " + err.Error()
				}
				vals = append(vals, "(?:"+v+")")
			} else {
				vals = append(vals, regexp.QuoteMeta(v))
			}
		}
		if len(vals) == 0 {
			continue
		}
		if isAll {
			for _, v := range vals {
				out = append(out, "(?i)"+v)
			}
		} else {
			out = append(out, "(?i)(?:"+strings.Join(vals, "|")+")")
		}
	}
	if len(out) == 0 {
		return nil, "no usable patterns (>= 3 chars)"
	}
	return out, ""
}

// compileSigmaCondition parses supported Sigma boolean expressions into MatchAll (AND) and Exclude (NOT) regex lists.
func compileSigmaCondition(cond string, selections map[string][]sigmaFieldClause, selPatterns map[string][]string, selReasons map[string]string) (matchAll []string, exclude []string, skipReason string) {
	terms, ok := splitTopLevelKeyword(cond, "and")
	if !ok {
		return nil, nil, "unbalanced parentheses in condition: " + cond
	}
	for _, term := range terms {
		t := strings.TrimSpace(term)
		if t == "" {
			continue
		}
		negated := false
		low := strings.ToLower(t)
		if strings.HasPrefix(low, "not ") {
			negated = true
			t = strings.TrimSpace(t[4:])
		}
		t = stripOuterParens(t)
		pats, isOrGroup, reason := evalPositiveTerm(t, selections, selPatterns, selReasons)
		if reason != "" {
			return nil, nil, reason
		}
		if negated {
			if isOrGroup || len(pats) == 1 {
				exclude = append(exclude, pats...)
			} else {
				return nil, nil, "unsupported negated multi-clause selection in condition: " + cond
			}
		} else {
			if isOrGroup {
				matchAll = append(matchAll, "(?:"+strings.Join(pats, "|")+")")
			} else {
				matchAll = append(matchAll, pats...)
			}
		}
	}
	if len(matchAll) == 0 {
		return nil, nil, "condition has no positive selection: " + cond
	}
	return matchAll, exclude, ""
}

func evalPositiveTerm(term string, selections map[string][]sigmaFieldClause, selPatterns map[string][]string, selReasons map[string]string) (patterns []string, isOr bool, skipReason string) {
	term = stripOuterParens(strings.TrimSpace(term))
	low := strings.ToLower(term)
	if strings.Contains(low, "not ") {
		return nil, false, "unsupported nested negation in condition: " + term
	}
	if strings.HasPrefix(low, "1 of ") || strings.HasPrefix(low, "all of ") {
		isOne := strings.HasPrefix(low, "1 of ")
		target := strings.TrimSpace(term[5:])
		if !isOne {
			target = strings.TrimSpace(term[7:])
		}
		matched := matchSelectionNames(target, selections)
		if len(matched) == 0 {
			return nil, false, "condition quantifier matched no selections: " + term
		}
		if isOne {
			var orAlts []string
			for _, name := range matched {
				ps := selPatterns[name]
				if len(ps) == 0 {
					return nil, false, "selection " + name + ": " + selReasons[name]
				}
				if len(ps) > 1 {
					return nil, false, "unsupported multi-clause selection inside OR/1-of: " + name
				}
				orAlts = append(orAlts, ps[0])
			}
			return orAlts, true, ""
		}
		var allPats []string
		for _, name := range matched {
			ps := selPatterns[name]
			if len(ps) == 0 {
				return nil, false, "selection " + name + ": " + selReasons[name]
			}
			allPats = append(allPats, ps...)
		}
		return allPats, false, ""
	}

	orParts, ok := splitTopLevelKeyword(term, "or")
	if !ok {
		return nil, false, "unbalanced parentheses in condition: " + term
	}
	if len(orParts) > 1 {
		var orAlts []string
		for _, part := range orParts {
			p := stripOuterParens(strings.TrimSpace(part))
			if strings.Contains(strings.ToLower(p), " and ") {
				return nil, false, "unsupported nested AND inside OR in condition: " + term
			}
			ps, subOr, reason := evalPositiveTerm(p, selections, selPatterns, selReasons)
			if reason != "" {
				return nil, false, reason
			}
			if subOr {
				orAlts = append(orAlts, ps...)
			} else if len(ps) == 1 {
				orAlts = append(orAlts, ps[0])
			} else {
				return nil, false, "unsupported multi-clause selection inside OR: " + p
			}
		}
		return orAlts, true, ""
	}

	if _, exists := selections[term]; !exists {
		return nil, false, "unknown selection in condition: " + term
	}
	ps := selPatterns[term]
	if len(ps) == 0 {
		return nil, false, "selection " + term + ": " + selReasons[term]
	}
	return ps, false, ""
}

func matchSelectionNames(target string, selections map[string][]sigmaFieldClause) []string {
	var names []string
	for name := range selections {
		if target == "them" {
			names = append(names, name)
			continue
		}
		if strings.HasSuffix(target, "*") {
			pref := strings.TrimSuffix(target, "*")
			if strings.HasPrefix(name, pref) {
				names = append(names, name)
			}
			continue
		}
		if name == target {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func stripOuterParens(s string) string {
	for strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") {
		depth := 0
		wrapsWhole := true
		for i := 0; i < len(s); i++ {
			if s[i] == '(' {
				depth++
			} else if s[i] == ')' {
				depth--
				if depth == 0 && i < len(s)-1 {
					wrapsWhole = false
					break
				}
			}
		}
		if !wrapsWhole || depth != 0 {
			break
		}
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

func splitTopLevelKeyword(s, kw string) ([]string, bool) {
	var parts []string
	depth := 0
	low := strings.ToLower(s)
	kwLen := len(kw)
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return nil, false
			}
		}
		if depth == 0 && i+kwLen <= len(s) && low[i:i+kwLen] == kw {
			leftOK := i == 0 || s[i-1] == ' ' || s[i-1] == '\t' || s[i-1] == ')'
			rightOK := i+kwLen == len(s) || s[i+kwLen] == ' ' || s[i+kwLen] == '\t' || s[i+kwLen] == '('
			if leftOK && rightOK {
				parts = append(parts, strings.TrimSpace(s[start:i]))
				start = i + kwLen
				i += kwLen - 1
			}
		}
	}
	if depth != 0 {
		return nil, false
	}
	parts = append(parts, strings.TrimSpace(s[start:]))
	return parts, true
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
