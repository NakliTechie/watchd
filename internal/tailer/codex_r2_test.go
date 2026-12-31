package tailer

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCopyTruncateDuringCallbackDetectedFromConsumedFingerprint(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "app.log")
	if err := os.WriteFile(logPath, nil, 0640); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var got []string
	truncatedOnce := false
	done := make(chan struct{})
	go func() {
		defer close(done)
		TailWithOptions(ctx, logPath, func(line string) {
			mu.Lock()
			got = append(got, line)
			shouldTrunc := !truncatedOnce && strings.Contains(line, "ORIGINAL_LINE")
			if shouldTrunc {
				truncatedOnce = true
			}
			mu.Unlock()
			if shouldTrunc {
				// Simulate copy-truncate + immediate regrowth PAST the original offset DURING onLine!
				replacement := strings.Repeat("REPLACEMENT_RECORD_PAYLOAD_0123456789\n", 5)
				_ = os.WriteFile(logPath, []byte(replacement), 0640)
			}
		}, TailOptions{PollInterval: 30 * time.Millisecond})
	}()

	time.Sleep(80 * time.Millisecond)
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0640)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("ORIGINAL_LINE_AAA_0123456789\n")
	_ = f.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n >= 6 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	foundReplacement := 0
	for _, l := range got {
		if strings.Contains(l, "REPLACEMENT_RECORD_PAYLOAD") {
			foundReplacement++
		}
	}
	if foundReplacement < 5 {
		t.Fatalf("expected all 5 replacement lines after mid-callback copy-truncate, got %d (all=%v)", foundReplacement, got)
	}
}

func TestContinuousWriterBoundedPerPollAllowsRotation(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "busy.log")
	if err := os.WriteFile(logPath, nil, 0640); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var sawRotated bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		TailWithOptions(ctx, logPath, func(line string) {
			if strings.Contains(line, "AFTER_ROTATE") {
				mu.Lock()
				sawRotated = true
				mu.Unlock()
			}
		}, TailOptions{
			PollInterval:    20 * time.Millisecond,
			MaxLinesPerPoll: 10,
		})
	}()

	time.Sleep(50 * time.Millisecond)
	// Write 50 lines to original file, then rotate and write AFTER_ROTATE to replacement.
	var sb strings.Builder
	for i := 0; i < 50; i++ {
		sb.WriteString(fmt.Sprintf("pre-line-%d\n", i))
	}
	_ = os.WriteFile(logPath, []byte(sb.String()), 0640)
	time.Sleep(30 * time.Millisecond)
	_ = os.Rename(logPath, logPath+".1")
	_ = os.WriteFile(logPath, []byte("AFTER_ROTATE_MARKER\n"), 0640)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		ok := sawRotated
		mu.Unlock()
		if ok {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if !sawRotated {
		t.Fatalf("expected bounded poll to process rotation despite backlog")
	}
}

func TestDrainingEvictionAndTruncatedLineCounters(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "rot.log")
	if err := os.WriteFile(logPath, nil, 0640); err != nil {
		t.Fatal(err)
	}
	beforeEvict := DrainingEvictionsCount()
	beforeTrunc := TruncatedLinesCount()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		TailWithOptions(ctx, logPath, func(string) {}, TailOptions{
			PollInterval: 20 * time.Millisecond,
			DrainGrace:   5 * time.Second,
		})
	}()

	time.Sleep(50 * time.Millisecond)
	// Trigger 6 rapid rotations (exceeding draining cap of 4) with partial trailing data.
	for i := 0; i < 6; i++ {
		f, _ := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0640)
		if f != nil {
			_, _ = f.WriteString("unterminated_partial")
			_ = f.Close()
		}
		time.Sleep(30 * time.Millisecond)
		_ = os.Rename(logPath, fmt.Sprintf("%s.%d", logPath, i))
		_ = os.WriteFile(logPath, []byte("new-gen\n"), 0640)
		time.Sleep(30 * time.Millisecond)
	}
	cancel()
	<-done

	if DrainingEvictionsCount() <= beforeEvict {
		t.Fatalf("expected DrainingEvictionsCount to increment on >4 rapid rotations")
	}
	if TruncatedLinesCount() <= beforeTrunc {
		t.Fatalf("expected TruncatedLinesCount to increment when evicting draining FD with partial trailing data")
	}
}
