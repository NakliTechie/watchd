package feeds

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/atrium-solutions/watchd/internal/rules"
)

func TestSigmaPrecedenceRejectsAmbiguousOrAnd(t *testing.T) {
	dir := t.TempDir()
	// a or b and c => a or (b and c), which cannot be faithfully flattened into MatchAll/Exclude.
	badYAML := `title: Mixed Precedence Rule
id: prec-bad-1
level: high
logsource:
  product: linux
  service: syslog
detection:
  sel_a:
    CommandLine|contains: 'alpha_cmd'
  sel_b:
    CommandLine|contains: 'beta_cmd'
  sel_c:
    CommandLine|contains: 'gamma_cmd'
  condition: sel_a or sel_b and sel_c
`
	if err := os.WriteFile(filepath.Join(dir, "bad.yml"), []byte(badYAML), 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportSigmaPath(filepath.Join(dir, "bad.yml")); err == nil {
		t.Fatalf("expected a or b and c to be rejected rather than misparsed as (a or b) and c")
	}

	// Explicit (a or b) and c IS faithfully representable.
	goodYAML := strings.ReplaceAll(badYAML, "sel_a or sel_b and sel_c", "(sel_a or sel_b) and sel_c")
	goodPath := filepath.Join(dir, "good.yml")
	if err := os.WriteFile(goodPath, []byte(goodYAML), 0640); err != nil {
		t.Fatal(err)
	}
	res, err := ImportSigmaPath(goodPath)
	if err != nil {
		t.Fatalf("expected (a or b) and c to compile cleanly, got: %v", err)
	}
	if res.Converted != 1 || len(res.Bundle.RegexRules) != 1 || len(res.Bundle.RegexRules[0].MatchAll) != 1 {
		t.Fatalf("unexpected compiled rule: %+v", res.Bundle.RegexRules)
	}
}

func TestSigmaDoesNotDropShortOrGenericValues(t *testing.T) {
	dir := t.TempDir()
	shortYAML := `title: Short Arg Rule
id: short-1
level: high
logsource:
  product: linux
detection:
  selection:
    Image|endswith: '/bin/rm'
    CommandLine|contains: '-r'
  condition: selection
`
	p := filepath.Join(dir, "short.yml")
	if err := os.WriteFile(p, []byte(shortYAML), 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportSigmaPath(p); err == nil {
		t.Fatalf("expected rule with required <3-char value '-r' to be rejected rather than silently weakened")
	}
}

func TestSigmaModifiersSemantics(t *testing.T) {
	dir := t.TempDir()
	yml := `title: Modifier Semantics Rule
id: mod-sem-1
level: high
logsource:
  product: linux
detection:
  sel_start:
    Image|startswith: '/tmp/drop'
  sel_end:
    Image|endswith: '/evil.sh'
  sel_cased:
    CommandLine|cased: 'SecretToken'
  sel_b64:
    CommandLine|base64: 'pwned'
  condition: sel_start and sel_end and sel_cased and sel_b64
`
	p := filepath.Join(dir, "mod.yml")
	if err := os.WriteFile(p, []byte(yml), 0640); err != nil {
		t.Fatal(err)
	}
	res, err := ImportSigmaPath(p)
	if err != nil {
		t.Fatalf("ImportSigmaPath failed: %v", err)
	}
	r := res.Bundle.RegexRules[0]
	allPats := append([]string{r.Pattern}, r.MatchAll...)
	var compiled []*regexp.Regexp
	for _, pat := range allPats {
		compiled = append(compiled, regexp.MustCompile(pat))
	}
	matchesAll := func(line string) bool {
		for _, re := range compiled {
			if !re.MatchString(line) {
				return false
			}
		}
		return true
	}

	b64 := base64.StdEncoding.EncodeToString([]byte("pwned"))
	good := `a0="/tmp/drop/evil.sh" a1="SecretToken" a2="` + b64 + `"`
	if !matchesAll(good) {
		t.Fatalf("expected exact matching line to satisfy all modifiers: %s (pats=%v)", good, allPats)
	}
	// Wrong case on cased token must NOT match.
	wrongCase := `a0="/tmp/drop/evil.sh" a1="secrettoken" a2="` + b64 + `"`
	if matchesAll(wrongCase) {
		t.Fatalf("expected cased modifier to reject wrong-case line")
	}
	// Unencoded plaintext instead of base64 must NOT match.
	wrongB64 := `a0="/tmp/drop/evil.sh" a1="SecretToken" a2="pwned"`
	if matchesAll(wrongB64) {
		t.Fatalf("expected base64 modifier to require base64-encoded payload")
	}
	// Wrong prefix on startswith (/var/tmp/drop instead of /tmp/drop) must NOT match.
	wrongStart := `a0="/var/tmp/drop/evil.sh" a1="SecretToken" a2="` + b64 + `"`
	if matchesAll(wrongStart) {
		t.Fatalf("expected startswith modifier to reject /var/tmp/drop")
	}
	// Extra suffix on endswith (/evil.sh.bak) must NOT match.
	wrongEnd := `a0="/tmp/drop/evil.sh.bak" a1="SecretToken" a2="` + b64 + `"`
	if matchesAll(wrongEnd) {
		t.Fatalf("expected endswith modifier to reject /evil.sh.bak")
	}
}

func TestSigmaRejectsGenericAuditRecordRule(t *testing.T) {
	dir := t.TempDir()
	yml := `title: Bare EXECVE Rule
id: bare-execve-1
level: critical
logsource:
  product: linux
  service: auditd
detection:
  selection:
    type: 'EXECVE'
  condition: selection
`
	p := filepath.Join(dir, "bare.yml")
	if err := os.WriteFile(p, []byte(yml), 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportSigmaPath(p); err == nil {
		t.Fatalf("expected bare EXECVE rule to be rejected")
	}
}

func TestBundledLinuxWebPackMatchesZeroBenignAuditRecords(t *testing.T) {
	packDir := filepath.Join("..", "..", "configs", "rules.d")
	cb, err := rules.LoadAndCompileDir(packDir)
	if err != nil {
		t.Fatalf("LoadAndCompileDir(%s): %v", packDir, err)
	}
	if len(cb.RegexRules) < 150 {
		t.Fatalf("expected bundled linux-web-pack.json to load >150 rules, got %d", len(cb.RegexRules))
	}

	benignLines := []string{
		`type=EXECVE msg=audit(1700000000.001:100): argc=2 a0="ls" a1="-la"`,
		`type=SYSCALL msg=audit(1700000000.001:101): arch=c000003e syscall=59 success=yes exit=0 comm="ls" exe="/usr/bin/ls"`,
		`type=PROCTITLE msg=audit(1700000000.001:102): proctitle=6C73002D6C61`,
		`type=PATH msg=audit(1700000000.001:103): item=0 name="/usr/bin/ls"`,
		`192.0.2.10 - - [31/Dec/2026:12:00:00 +0000] "GET /index.html HTTP/1.1" 200 1024 "-" "Mozilla/5.0"`,
		`Dec 31 12:00:00 host sshd[1234]: Accepted publickey for ubuntu from 192.0.2.10 port 55555 ssh2`,
	}

	for _, cr := range cb.RegexRules {
		for _, line := range benignLines {
			if !cr.Re.MatchString(line) {
				continue
			}
			allOK := true
			for _, m := range cr.MatchAll {
				if !m.MatchString(line) {
					allOK = false
					break
				}
			}
			if !allOK {
				continue
			}
			excluded := false
			for _, e := range cr.Exclude {
				if e.MatchString(line) {
					excluded = true
					break
				}
			}
			if !excluded {
				t.Fatalf("bundled rule %s (%s) matched benign record %q", cr.Def.ID, cr.Def.Title, line)
			}
		}
	}
}
