package feeds

import (
	"crypto/sha256"
	"encoding/base64"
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

var benignAuditCanaries = []string{
	`type=EXECVE msg=audit(1700000000.001:100): argc=2 a0="ls" a1="-la"`,
	`type=SYSCALL msg=audit(1700000000.001:101): arch=c000003e syscall=59 success=yes exit=0 comm="ls" exe="/usr/bin/ls"`,
	`type=PROCTITLE msg=audit(1700000000.001:102): proctitle=6C73002D6C61`,
	`type=PATH msg=audit(1700000000.001:103): item=0 name="/usr/bin/ls"`,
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
	compiledPos := make([]*regexp.Regexp, 0, len(matchAll))
	for _, p := range matchAll {
		re, err := regexp.Compile(p)
		if err != nil {
			return rules.RegexRuleDef{}, "regex compile error: " + err.Error()
		}
		compiledPos = append(compiledPos, re)
	}
	compiledExcl := make([]*regexp.Regexp, 0, len(exclude))
	for _, p := range exclude {
		re, err := regexp.Compile(p)
		if err != nil {
			return rules.RegexRuleDef{}, "exclude regex compile error: " + err.Error()
		}
		compiledExcl = append(compiledExcl, re)
	}

	// Reject rules that match benign generic audit records (e.g., bare EXECVE/SYSCALL/PATH/PROCTITLE).
	for _, canary := range benignAuditCanaries {
		allMatch := true
		for _, re := range compiledPos {
			if !re.MatchString(canary) {
				allMatch = false
				break
			}
		}
		if !allMatch {
			continue
		}
		excluded := false
		for _, re := range compiledExcl {
			if re.MatchString(canary) {
				excluded = true
				break
			}
		}
		if !excluded {
			return rules.RegexRuleDef{}, "rule matches benign generic audit record"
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
// Never silently drops required clauses or short/generic values; rejects the selection instead.
func compileSigmaSelection(clauses []sigmaFieldClause) ([]string, string) {
	if len(clauses) == 0 {
		return nil, "empty selection"
	}
	var out []string
	for _, fc := range clauses {
		isRegex := false
		isAll := false
		isStartsWith := false
		isEndsWith := false
		isBase64 := false
		isCased := false
		for _, mod := range fc.Modifiers {
			switch strings.ToLower(strings.TrimSpace(mod)) {
			case "re":
				isRegex = true
			case "all":
				isAll = true
			case "contains":
				// default unanchored substring matching
			case "startswith":
				isStartsWith = true
			case "endswith":
				isEndsWith = true
			case "base64":
				isBase64 = true
			case "cased":
				isCased = true
			default:
				return nil, "unsupported field modifier: " + mod
			}
		}
		if isRegex && (isStartsWith || isEndsWith || isBase64) {
			return nil, "unsupported modifier combination with re on field " + fc.Field
		}
		if len(fc.Values) == 0 {
			return nil, "empty values in field " + fc.Field
		}

		var vals []string
		for _, v := range fc.Values {
			if v == "" {
				return nil, "empty value in field " + fc.Field
			}
			if !isBase64 && len(v) < 3 {
				return nil, fmt.Sprintf("required value too short (<3 chars) in field %s: %q", fc.Field, v)
			}
			if noisyGenericPatterns[strings.ToLower(strings.TrimSpace(v))] {
				return nil, fmt.Sprintf("required value is overly generic in field %s: %q", fc.Field, v)
			}
			var pat string
			if isRegex {
				if _, err := regexp.Compile(v); err != nil {
					return nil, "invalid regex in selection: " + err.Error()
				}
				pat = "(?:" + v + ")"
			} else {
				lit := v
				if isBase64 {
					lit = base64.StdEncoding.EncodeToString([]byte(v))
				}
				pat = regexp.QuoteMeta(lit)
				if isStartsWith {
					pat = `(?:^|[\s"'=:,;|])` + pat
				}
				if isEndsWith {
					pat = pat + `(?:$|[\s"'=:,;|\r\n])`
				}
			}
			vals = append(vals, pat)
		}

		// Base64 is inherently case-sensitive; cased explicitly requests case-sensitive matching.
		prefix := "(?i)"
		if isCased || isBase64 {
			prefix = ""
		}
		if isAll {
			for _, v := range vals {
				out = append(out, prefix+v)
			}
		} else if len(vals) == 1 {
			out = append(out, prefix+vals[0])
		} else {
			out = append(out, prefix+"(?:"+strings.Join(vals, "|")+")")
		}
	}
	if len(out) == 0 {
		return nil, "no usable patterns"
	}
	return out, ""
}

type sigmaExprKind int

const (
	exprSel sigmaExprKind = iota
	exprNot
	exprAnd
	exprOr
	exprOneOf
	exprAllOf
)

type sigmaExpr struct {
	kind   sigmaExprKind
	val    string
	left   *sigmaExpr
	right  *sigmaExpr
	child  *sigmaExpr
}

type sigmaParser struct {
	tokens []string
	pos    int
}

func tokenizeSigmaCond(cond string) []string {
	var toks []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(cond); i++ {
		c := cond[i]
		switch c {
		case '(', ')':
			flush()
			toks = append(toks, string(c))
		case ' ', '\t', '\r', '\n':
			flush()
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return toks
}

func (p *sigmaParser) peek() string {
	if p.pos >= len(p.tokens) {
		return ""
	}
	return p.tokens[p.pos]
}

func (p *sigmaParser) next() string {
	t := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return t
}

func (p *sigmaParser) parseOr() (*sigmaExpr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for strings.EqualFold(p.peek(), "or") {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = &sigmaExpr{kind: exprOr, left: left, right: right}
	}
	return left, nil
}

func (p *sigmaParser) parseAnd() (*sigmaExpr, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for strings.EqualFold(p.peek(), "and") {
		p.next()
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		left = &sigmaExpr{kind: exprAnd, left: left, right: right}
	}
	return left, nil
}

func (p *sigmaParser) parseNot() (*sigmaExpr, error) {
	if strings.EqualFold(p.peek(), "not") {
		p.next()
		child, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return &sigmaExpr{kind: exprNot, child: child}, nil
	}
	return p.parsePrimary()
}

func (p *sigmaParser) parsePrimary() (*sigmaExpr, error) {
	tok := p.peek()
	if tok == "" {
		return nil, fmt.Errorf("unexpected end of condition")
	}
	if tok == "(" {
		p.next()
		expr, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.peek() != ")" {
			return nil, fmt.Errorf("unbalanced parentheses in condition")
		}
		p.next()
		return expr, nil
	}
	if tok == ")" {
		return nil, fmt.Errorf("unexpected ')' in condition")
	}
	if (tok == "1" || strings.EqualFold(tok, "all")) && p.pos+2 < len(p.tokens) && strings.EqualFold(p.tokens[p.pos+1], "of") {
		q := p.next()
		p.next() // "of"
		target := p.next()
		if target == "(" || target == ")" {
			return nil, fmt.Errorf("invalid quantifier target %q", target)
		}
		if q == "1" {
			return &sigmaExpr{kind: exprOneOf, val: target}, nil
		}
		return &sigmaExpr{kind: exprAllOf, val: target}, nil
	}
	p.next()
	return &sigmaExpr{kind: exprSel, val: tok}, nil
}

// compileSigmaCondition parses Sigma boolean expressions with standard precedence (or < and < not)
// into MatchAll (AND) and Exclude (NOT) regex lists, rejecting expressions that cannot be faithfully
// represented in watchd's flat MatchAll/Exclude rule schema.
func compileSigmaCondition(cond string, selections map[string][]sigmaFieldClause, selPatterns map[string][]string, selReasons map[string]string) (matchAll []string, exclude []string, skipReason string) {
	toks := tokenizeSigmaCond(cond)
	if len(toks) == 0 {
		return nil, nil, "empty condition"
	}
	p := &sigmaParser{tokens: toks}
	root, err := p.parseOr()
	if err != nil {
		return nil, nil, err.Error() + ": " + cond
	}
	if p.pos != len(p.tokens) {
		return nil, nil, fmt.Sprintf("unexpected token %q in condition: %s", p.peek(), cond)
	}

	var compileTop func(n *sigmaExpr) string
	compileTop = func(n *sigmaExpr) string {
		switch n.kind {
		case exprAnd:
			if r := compileTop(n.left); r != "" {
				return r
			}
			return compileTop(n.right)
		case exprNot:
			pats, r := evalDisjunctionOfSingleClauses(n.child, selections, selPatterns, selReasons)
			if r != "" {
				return "unsupported negated expression in condition (" + r + "): " + cond
			}
			exclude = append(exclude, pats...)
			return ""
		case exprOr, exprOneOf:
			pats, r := evalDisjunctionOfSingleClauses(n, selections, selPatterns, selReasons)
			if r != "" {
				return r
			}
			if len(pats) == 1 {
				matchAll = append(matchAll, pats[0])
			} else {
				matchAll = append(matchAll, "(?:"+strings.Join(pats, "|")+")")
			}
			return ""
		case exprAllOf:
			matched := matchSelectionNames(n.val, selections)
			if len(matched) == 0 {
				return "condition quantifier matched no selections: all of " + n.val
			}
			for _, name := range matched {
				ps := selPatterns[name]
				if len(ps) == 0 {
					return "selection " + name + ": " + selReasons[name]
				}
				matchAll = append(matchAll, ps...)
			}
			return ""
		case exprSel:
			if _, exists := selections[n.val]; !exists {
				return "unknown selection in condition: " + n.val
			}
			ps := selPatterns[n.val]
			if len(ps) == 0 {
				return "selection " + n.val + ": " + selReasons[n.val]
			}
			matchAll = append(matchAll, ps...)
			return ""
		default:
			return "unsupported expression node"
		}
	}

	if r := compileTop(root); r != "" {
		return nil, nil, r
	}
	if len(matchAll) == 0 {
		return nil, nil, "condition has no positive selection: " + cond
	}
	return matchAll, exclude, ""
}

// evalDisjunctionOfSingleClauses evaluates a node that must be an OR (or 1-of) of single-clause
// positive selections, returning each alternative regex. Rejects nested AND, NOT, or multi-clause
// selections that cannot be faithfully represented in a flat MatchAll/Exclude schema.
func evalDisjunctionOfSingleClauses(n *sigmaExpr, selections map[string][]sigmaFieldClause, selPatterns map[string][]string, selReasons map[string]string) ([]string, string) {
	switch n.kind {
	case exprOr:
		l, r := evalDisjunctionOfSingleClauses(n.left, selections, selPatterns, selReasons)
		if r != "" {
			return nil, r
		}
		ri, r := evalDisjunctionOfSingleClauses(n.right, selections, selPatterns, selReasons)
		if r != "" {
			return nil, r
		}
		return append(l, ri...), ""
	case exprOneOf:
		matched := matchSelectionNames(n.val, selections)
		if len(matched) == 0 {
			return nil, "condition quantifier matched no selections: 1 of " + n.val
		}
		var out []string
		for _, name := range matched {
			ps := selPatterns[name]
			if len(ps) == 0 {
				return nil, "selection " + name + ": " + selReasons[name]
			}
			if len(ps) > 1 {
				return nil, "unsupported multi-clause selection inside OR/1-of: " + name
			}
			out = append(out, ps[0])
		}
		return out, ""
	case exprSel:
		if _, exists := selections[n.val]; !exists {
			return nil, "unknown selection in condition: " + n.val
		}
		ps := selPatterns[n.val]
		if len(ps) == 0 {
			return nil, "selection " + n.val + ": " + selReasons[n.val]
		}
		if len(ps) > 1 {
			return nil, "unsupported multi-clause selection inside OR/NOT: " + n.val
		}
		return []string{ps[0]}, ""
	case exprAnd:
		return nil, "unsupported nested AND inside OR/NOT"
	case exprAllOf:
		return nil, "unsupported all-of inside OR/NOT"
	case exprNot:
		return nil, "unsupported nested negation"
	default:
		return nil, "unsupported expression"
	}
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
