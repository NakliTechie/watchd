package alert

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atrium-solutions/watchd/internal/config"
)

func TestCooldownOwnershipPreventsStaleFailureErasingP0(t *testing.T) {
	cfg := config.Default().Alert
	cfg.Silent = true
	cfg.CooldownSeconds = 300
	cfg.MinSeverity = "P2"
	disp, err := NewDispatcher(cfg, "test-host")
	if err != nil {
		t.Fatal(err)
	}

	p1Entered := make(chan struct{}, 1)
	releaseP1 := make(chan struct{})
	var p0Count atomic.Int64

	disp.RegisterSink(funcSink{
		name: "ownership",
		fn: func(ctx context.Context, ev Event) error {
			if ev.Severity == "P1" {
				select {
				case p1Entered <- struct{}{}:
				default:
				}
				<-releaseP1
				return errors.New("p1 permanent failure")
			}
			p0Count.Add(1)
			return nil
		},
	})

	// 1. Emit P1 (enters normal worker and blocks).
	disp.Emit(Event{RuleID: "RULE-OWN", Severity: "P1", Title: "p1", DedupKey: "k1"})
	<-p1Entered

	// 2. Escalate same key to P0 (admitted to P0 worker, overwrites cooldown with P0's eventID).
	disp.Emit(Event{RuleID: "RULE-OWN", Severity: "P0", Title: "p0", DedupKey: "k1"})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && p0Count.Load() < 1 {
		time.Sleep(10 * time.Millisecond)
	}

	// 3. Release P1 so all its retries fail. Because P0 owns the cooldown, P1 failure must NOT delete it!
	close(releaseP1)
	time.Sleep(2500 * time.Millisecond)

	// 4. Emit duplicate P0 with same key: must still be suppressed by cooldown!
	disp.Emit(Event{RuleID: "RULE-OWN", Severity: "P0", Title: "p0-dup", DedupKey: "k1"})
	disp.Close()

	if p0Count.Load() != 1 {
		t.Fatalf("expected P0 cooldown to survive stale P1 failure (want 1 P0 delivery, got %d)", p0Count.Load())
	}
}

func TestP0WorkerDeliversPromptlyWhileNormalWorkerBlocks(t *testing.T) {
	cfg := config.Default().Alert
	cfg.Silent = true
	cfg.CooldownSeconds = 0
	cfg.MinSeverity = "P2"
	disp, err := NewDispatcher(cfg, "test-host")
	if err != nil {
		t.Fatal(err)
	}

	p1Started := make(chan struct{})
	releaseP1 := make(chan struct{})
	p0Done := make(chan time.Duration, 1)
	var emitP0At time.Time

	disp.RegisterSink(funcSink{
		name: "p0-fast",
		fn: func(ctx context.Context, ev Event) error {
			if ev.Severity == "P1" {
				select {
				case p1Started <- struct{}{}:
				default:
				}
				<-releaseP1
				return nil
			}
			p0Done <- time.Since(emitP0At)
			return nil
		},
	})

	disp.Emit(Event{RuleID: "P1-SLOW", Severity: "P1", Title: "slow", DedupKey: "a"})
	<-p1Started

	emitP0At = time.Now()
	disp.Emit(Event{RuleID: "P0-URGENT", Severity: "P0", Title: "urgent", DedupKey: "b"})

	select {
	case lat := <-p0Done:
		if lat > 500*time.Millisecond {
			t.Fatalf("expected P0 delivery while P1 blocked to be prompt (<500ms), got %v", lat)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("P0 alert was head-of-line blocked by P1 worker")
	}

	close(releaseP1)
	disp.Close()
}

func TestWardFileAndWebhookDecoupledWorkersShareEventID(t *testing.T) {
	dir := t.TempDir()
	sigFile := filepath.Join(dir, "signals.jsonl")

	var mu sync.Mutex
	var webhookSig WardSignal
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var s WardSignal
		_ = json.NewDecoder(r.Body).Decode(&s)
		mu.Lock()
		webhookSig = s
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	cfg := config.Default().Alert
	cfg.Silent = true
	cfg.CooldownSeconds = 0
	cfg.MinSeverity = "P2"
	cfg.Routes = map[string][]string{"P0": {"ward"}}
	cfg.Sinks.Ward = config.WardSinkCfg{
		SignalsFile: sigFile,
		WebhookURL:  srv.URL,
	}

	disp, err := NewDispatcher(cfg, "test-host")
	if err != nil {
		t.Fatal(err)
	}
	names := disp.SinkNames()
	if len(names) != 2 || names[0] != "ward_file" || names[1] != "ward_webhook" {
		disp.Close()
		t.Fatalf("expected decoupled ward_file and ward_webhook workers, got %v", names)
	}

	disp.Emit(Event{RuleID: "SQLI-01", Severity: "P0", Title: "sqli", DedupKey: "k"})
	disp.Close()

	raw, err := os.ReadFile(sigFile)
	if err != nil {
		t.Fatalf("read signals file: %v", err)
	}
	var fileSig WardSignal
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(raw))), &fileSig); err != nil {
		t.Fatalf("unmarshal file signal: %v", err)
	}
	if fileSig.ID == "" || fileSig.ID != webhookSig.ID {
		t.Fatalf("expected ward_file and ward_webhook to share Event.ID, got file=%q webhook=%q", fileSig.ID, webhookSig.ID)
	}
}

func TestSMTPQuitErrorAfterDataAcceptDoesNotFail(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Minimal fake SMTP server that accepts DATA (250 OK) and immediately drops the TCP connection on QUIT.
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		w := bufio.NewWriter(conn)
		r := bufio.NewReader(conn)
		writeLine := func(s string) {
			_, _ = w.WriteString(s + "\r\n")
			_ = w.Flush()
		}
		writeLine("220 test.smtp ESMTP")
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			up := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "HELO"):
				writeLine("250-test.smtp")
				writeLine("250 OK")
			case strings.HasPrefix(up, "MAIL FROM"):
				writeLine("250 OK")
			case strings.HasPrefix(up, "RCPT TO"):
				writeLine("250 OK")
			case up == "DATA":
				writeLine("354 End data with <CR><LF>.<CR><LF>")
				for {
					dl, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if strings.TrimSpace(dl) == "." {
						break
					}
				}
				writeLine("250 2.0.0 OK accepted")
			case up == "QUIT":
				// Drop connection abruptly without 221 reply!
				return
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := sendSMTPContext(ctx, ln.Addr().String(), "127.0.0.1", nil, "watchd@test", []string{"ops@test"}, []byte("Subject: test\r\n\r\nhi")); err != nil {
		t.Fatalf("expected SMTP delivery to succeed after DATA 250 OK despite QUIT drop, got: %v", err)
	}
}
