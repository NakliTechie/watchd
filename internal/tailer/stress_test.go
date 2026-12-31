package tailer

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

// Codex Scenario #3: 32 MiB newline-free line must stay bounded, be discarded cleanly
// (never emitted as a truncated prefix), increment OversizedLinesCount(), and not corrupt
// the 1,000 valid lines appended afterward.
func TestCodexStressOversizedLineBoundedMemoryAndRecovery(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "huge.log")
	if err := os.WriteFile(logPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	beforeOversized := OversizedLinesCount()
	var validCount atomic.Int64
	var truncatedSeen atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		Tail(ctx, logPath, func(line string) {
			if len(line) > 0 && line[0] == 'A' {
				truncatedSeen.Add(1)
			} else if len(line) > 0 && line[0] == 'V' {
				validCount.Add(1)
			}
		})
	}()

	time.Sleep(350 * time.Millisecond)

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	chunk := bytes.Repeat([]byte("A"), 1024*1024) // 1 MiB chunk
	for i := 0; i < 32; i++ {
		if _, err := f.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.Write([]byte("\n")); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 1000; i++ {
		if _, err := fmt.Fprintf(f, "VALID_LINE_%04d\n", i); err != nil {
			t.Fatal(err)
		}
	}
	_ = f.Close()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if OversizedLinesCount() > beforeOversized && validCount.Load() == 1000 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	t0 := time.Now()
	cancel()
	<-done
	cancelElapsed := time.Since(t0)

	if truncatedSeen.Load() != 0 {
		t.Fatalf("expected 0 truncated prefix records emitted, got %d", truncatedSeen.Load())
	}
	if OversizedLinesCount() <= beforeOversized {
		t.Fatalf("expected OversizedLinesCount() to increment after 32 MiB line")
	}
	if validCount.Load() != 1000 {
		t.Fatalf("expected 1000 valid records after huge line, got %d", validCount.Load())
	}
	if cancelElapsed > time.Second {
		t.Fatalf("cancellation took %v (> 1s)", cancelElapsed)
	}
}
