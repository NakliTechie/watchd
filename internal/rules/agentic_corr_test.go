package rules

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/atrium-solutions/watchd/internal/alert"
	"github.com/atrium-solutions/watchd/internal/config"
)

func readRuleEvents(t *testing.T, path string) []alert.Event {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open alert log: %v", err)
	}
	defer f.Close()
	var out []alert.Event
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var ev alert.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err == nil && ev.RuleID != "" {
			out = append(out, ev)
		}
	}
	return out
}

func hasRuleEvent(events []alert.Event, id, sev string) bool {
	for _, ev := range events {
		if ev.RuleID == id && (sev == "" || ev.Severity == sev) {
			return true
		}
	}
	return false
}

func countRuleEvent(events []alert.Event, id string) int {
	n := 0
	for _, ev := range events {
		if ev.RuleID == id {
			n++
		}
	}
	return n
}

func TestNginxAIReaderAndRegistryWriteAndMultiTactic(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "alerts.jsonl")
	cfg := config.Default()
	cfg.Alert.CooldownSeconds = 0
	cfg.Alert.MinSeverity = "P2"
	cfg.Alert.Silent = true
	cfg.Alert.AlertLogFile = logPath
	cfg.RulesDir = "../../configs/rules.d"

	disp, err := alert.NewDispatcher(cfg.Alert, "test-host")
	if err != nil {
		t.Fatal(err)
	}
	eng := New(cfg, disp)

	// FP: Benign AI reader on public blog page with no prior tactics
	eng.ProcessNginxAccessLine(`198.51.100.10 - - [30/Dec/2026:10:00:01 +0000] "GET /blog/post-1 HTTP/1.1" 200 1234 "-" "ClaudeBot/1.0"`)
	// FP: Read-only GET on container registry
	eng.ProcessNginxAccessLine(`198.51.100.11 - - [30/Dec/2026:10:00:02 +0000] "GET /v2/app/manifests/latest HTTP/1.1" 200 512 "-" "docker/24.0"`)

	// TP: 3 distinct tactics from 203.0.113.55 -> triggers NGINX-WEB-EXPLOIT, NGINX-REGISTRY-WRITE, NGINX-AI-READER-PROBE (P0), and CORR-MULTI-TACTIC (P0)
	eng.ProcessNginxAccessLine(`203.0.113.55 - - [30/Dec/2026:10:00:03 +0000] "GET /.env HTTP/1.1" 404 12 "-" "Mozilla/5.0"`)
	eng.ProcessNginxAccessLine(`203.0.113.55 - - [30/Dec/2026:10:00:04 +0000] "POST /v2/app/blobs/uploads/ HTTP/1.1" 401 12 "-" "curl/8.4"`)
	eng.ProcessNginxAccessLine(`203.0.113.55 - - [30/Dec/2026:10:00:05 +0000] "GET /api/v1/users HTTP/1.1" 200 800 "-" "Claude-User/1.0"`)
	// TP: Offensive framework probe URI
	eng.ProcessNginxAccessLine(`203.0.113.66 - - [30/Dec/2026:10:00:06 +0000] "GET /downloads/.artex_probe_9f8a7b/artex_probe.txt HTTP/1.1" 404 12 "-" "Mozilla/5.0"`)

	disp.Close()
	events := readRuleEvents(t, logPath)

	if countRuleEvent(events, "NGINX-AOF-PROBE") != 1 {
		t.Fatalf("expected 1 NGINX-AOF-PROBE, got %d", countRuleEvent(events, "NGINX-AOF-PROBE"))
	}

	if countRuleEvent(events, "NGINX-REGISTRY-WRITE") != 1 {
		t.Fatalf("expected 1 NGINX-REGISTRY-WRITE, got %d", countRuleEvent(events, "NGINX-REGISTRY-WRITE"))
	}
	if !hasRuleEvent(events, "NGINX-AI-READER-PROBE", "P0") {
		t.Fatalf("expected P0 NGINX-AI-READER-PROBE for co-occurring AI reader UA")
	}
	if !hasRuleEvent(events, "CORR-MULTI-TACTIC", "P0") {
		t.Fatalf("expected P0 CORR-MULTI-TACTIC after 3 distinct tactics from 203.0.113.55")
	}
	if countRuleEvent(events, "NGINX-AI-READER-PROBE") != 1 {
		t.Fatalf("expected exactly 1 NGINX-AI-READER-PROBE (no FP on /blog), got %d", countRuleEvent(events, "NGINX-AI-READER-PROBE"))
	}
}

func TestFixedRhythmSprayDetection(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "alerts.jsonl")
	cfg := config.Default()
	cfg.Alert.CooldownSeconds = 0
	cfg.Alert.MinSeverity = "P2"
	cfg.Alert.Silent = true
	cfg.Alert.AlertLogFile = logPath
	cfg.RulesDir = "../../configs/rules.d"

	disp, err := alert.NewDispatcher(cfg.Alert, "test-host")
	if err != nil {
		t.Fatal(err)
	}
	eng := New(cfg, disp)

	base := time.Now().UTC().Add(-2 * time.Minute)
	// TP: 6 failures spaced almost exactly 5.0s apart (low jitter)
	for i := 0; i < 6; i++ {
		jitter := time.Duration(i%2) * 150 * time.Millisecond
		eng.recordAuthFailureRhythm("203.0.113.77", "ssh_auth", base.Add(time.Duration(i)*5*time.Second+jitter))
	}
	// FP: Irregular human typing intervals
	offsets := []int{0, 2, 24, 29, 80, 91}
	for _, sec := range offsets {
		eng.recordAuthFailureRhythm("198.51.100.88", "ssh_auth", base.Add(time.Duration(sec)*time.Second))
	}

	disp.Close()
	events := readRuleEvents(t, logPath)

	if !hasRuleEvent(events, "SPRAY-RHYTHM-01", "P1") {
		t.Fatalf("expected P1 SPRAY-RHYTHM-01 for low-jitter 5s rhythm spray")
	}
	if countRuleEvent(events, "SPRAY-RHYTHM-01") != 1 {
		t.Fatalf("expected exactly 1 SPRAY-RHYTHM-01 (irregular intervals must not trigger), got %d", countRuleEvent(events, "SPRAY-RHYTHM-01"))
	}
}

func TestExtensiveStressMixedWorkload(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "alerts.jsonl")
	rulesDir := t.TempDir()
	rawWeb, err := os.ReadFile("../../configs/rules.d/default-web.json")
	if err != nil {
		t.Fatalf("read default-web.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "default-web.json"), rawWeb, 0644); err != nil {
		t.Fatalf("write default-web.json: %v", err)
	}
	cfg := config.Default()
	cfg.Alert.CooldownSeconds = 300
	cfg.Alert.MinSeverity = "P2"
	cfg.Alert.Silent = true
	cfg.Alert.AlertLogFile = logPath
	cfg.RulesDir = rulesDir
	cfg.Thresholds.MaxWindowMapEntries = 2000

	disp, err := alert.NewDispatcher(cfg.Alert, "test-host")
	if err != nil {
		t.Fatal(err)
	}
	eng := New(cfg, disp)

	const workers = 4
	const linesPerWorker = 25000 // 100,000 total concurrent mixed lines under -race
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < linesPerWorker; i++ {
				switch i % 500 {
				case 0:
					eng.ProcessNginxAccessLine(fmt.Sprintf(`203.0.113.%d - - [30/Dec/2026:10:00:01 +0000] "GET /items?q=UNION%%20SELECT%%201 HTTP/1.1" 200 10 "-" "Mozilla/5.0"`, (id*10+i)%250+1))
				case 1:
					eng.ProcessNginxAccessLine(fmt.Sprintf(`203.0.113.%d - - [30/Dec/2026:10:00:02 +0000] "POST /v2/repo/blobs/uploads/ HTTP/1.1" 401 10 "-" "curl/8.4"`, (id*10+i)%250+1))
				case 2:
					eng.ProcessNginxAccessLine(fmt.Sprintf(`203.0.113.%d - - [30/Dec/2026:10:00:03 +0000] "GET /.claude/settings.json HTTP/1.1" 404 10 "-" "Claude-User/1.0"`, (id*10+i)%250+1))
				default:
					eng.ProcessNginxAccessLine(fmt.Sprintf(`198.51.%d.%d - - [30/Dec/2026:10:00:04 +0000] "GET /api/v1/health HTTP/1.1" 200 42 "-" "Mozilla/5.0"`, i%200, (id*50+i)%250+1))
				}
			}
		}(w)
	}
	wg.Wait()
	disp.Close()

	if eng.LinesScanned() != workers*linesPerWorker {
		t.Fatalf("expected %d lines scanned, got %d", workers*linesPerWorker, eng.LinesScanned())
	}
	events := readRuleEvents(t, logPath)
	if !hasRuleEvent(events, "NGINX-SQLI-PROBE", "P0") || !hasRuleEvent(events, "NGINX-REGISTRY-WRITE", "P0") || !hasRuleEvent(events, "NGINX-AI-CONFIG-PROBE", "") {
		t.Fatalf("expected all hostile classes detected during 100k concurrent stress run")
	}
	eng.mu.Lock()
	tacticMapLen := eng.ipTactics.len()
	eng.mu.Unlock()
	if tacticMapLen > cfg.Thresholds.MaxWindowMapEntries {
		t.Fatalf("ipTactics exceeded MaxWindowMapEntries: %d > %d", tacticMapLen, cfg.Thresholds.MaxWindowMapEntries)
	}
}
