package feeds

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/atrium-solutions/watchd/internal/rules"
)

func TestImportSigmaPath(t *testing.T) {
	dir := t.TempDir()

	// 1. Supported webserver Sigma rule (should convert -> log_type: nginx_access, P0)
	webRule := `title: AI Assistant Config Probe
id: db776558-1bca-5ae6-abc9-be4454830251
level: high
logsource:
  category: webserver
detection:
  selection:
    cs-uri-stem|contains:
      - '/.claude/.credentials.json'
      - '/.mcp.json'
  condition: selection
`
	// 2. Supported Linux regex Sigma rule (should convert -> log_type: any, P1)
	lnxRule := `title: Reverse SOCKS Tunnel Client
id: 147b8042-c9c9-4f7d-9c6a-86e7e3bd90a2
level: medium
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    CommandLine|re: 'client\s+\S+\s+R:socks'
  condition: selection
`
	// 3. Unsupported Windows Sigma rule (must be skipped cleanly)
	winRule := `title: LSASS Minidump
id: 99999999-1111-2222-3333-444444444444
level: critical
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    CommandLine|contains: 'comsvcs.dll'
  condition: selection
`
	_ = os.WriteFile(filepath.Join(dir, "01_web.yml"), []byte(webRule), 0644)
	_ = os.WriteFile(filepath.Join(dir, "02_lnx.yml"), []byte(lnxRule), 0644)
	_ = os.WriteFile(filepath.Join(dir, "03_win.yml"), []byte(winRule), 0644)

	res, err := ImportSigmaPath(dir)
	if err != nil {
		t.Fatalf("ImportSigmaPath: %v", err)
	}
	if res.Converted != 2 || res.Skipped != 1 {
		t.Fatalf("expected converted=2 skipped=1, got converted=%d skipped=%d warnings=%v", res.Converted, res.Skipped, res.Warnings)
	}
	if res.Bundle.RegexRules[0].LogType != "nginx_access" || res.Bundle.RegexRules[0].Severity != "P0" {
		t.Fatalf("unexpected web rule mapping: %+v", res.Bundle.RegexRules[0])
	}
	if res.Bundle.RegexRules[1].LogType != "syslog" || res.Bundle.RegexRules[1].Severity != "P1" {
		t.Fatalf("unexpected linux rule mapping: %+v", res.Bundle.RegexRules[1])
	}

	// Verify the generated bundle compiles cleanly via rules.LoadAndCompileDir
	outDir := t.TempDir()
	outFile := filepath.Join(outDir, "sigma.json")
	if err := os.WriteFile(outFile, res.BundleBytes, 0640); err != nil {
		t.Fatal(err)
	}
	cb, err := rules.LoadAndCompileDir(outDir)
	if err != nil {
		t.Fatalf("LoadAndCompileDir rejected generated Sigma bundle: %v", err)
	}
	if len(cb.RegexRules) != 2 {
		t.Fatalf("expected 2 compiled rules, got %d", len(cb.RegexRules))
	}
}
