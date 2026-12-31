package tailer

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestTailDetectsCopyTruncateWithRapidRegrowth(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "app.log")
	initial := strings.Repeat("OLD-LINE-CONTENT-0123456789\n", 10)
	if err := os.WriteFile(logPath, []byte(initial), 0640); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var got []string
	go TailWithOptions(ctx, logPath, func(line string) {
		mu.Lock()
		got = append(got, line)
		mu.Unlock()
	}, TailOptions{PollInterval: 30 * time.Millisecond})

	time.Sleep(80 * time.Millisecond)

	// Copy-truncate AND immediately regrow past the previous file size!
	regrown := strings.Repeat("NEW-GENERATION-LINE-ABCDEFGH\n", 20)
	if err := os.WriteFile(logPath, []byte(regrown), 0640); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n >= 20 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 20 {
		t.Fatalf("expected all 20 lines after copy-truncate regrowth, got %d", len(got))
	}
	if got[0] != "NEW-GENERATION-LINE-ABCDEFGH" {
		t.Fatalf("unexpected first line: %q", got[0])
	}
}

func TestTailDrainsLateWritesOnRotationAndDiscardsOversizedLines(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "rot.log")
	fOld, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY, 0640)
	if err != nil {
		t.Fatal(err)
	}
	defer fOld.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var got []string
	var oversized atomic.Int32
	go TailWithOptions(ctx, logPath, func(line string) {
		mu.Lock()
		got = append(got, line)
		mu.Unlock()
	}, TailOptions{
		PollInterval: 25 * time.Millisecond,
		DrainGrace:   400 * time.Millisecond,
		MaxLineBytes: 128,
		OnOversizedLine: func(string, int) {
			oversized.Add(1)
		},
	})

	time.Sleep(60 * time.Millisecond)

	// Rotate: rename old file and create new file at logPath.
	if err := os.Rename(logPath, logPath+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, []byte("new-file-line\n"+strings.Repeat("X", 200)+"\nafter-oversized\n"), 0640); err != nil {
		t.Fatal(err)
	}
	// Late write to the old FD AFTER rotation!
	time.Sleep(60 * time.Millisecond)
	_, _ = fOld.WriteString("late-old-fd-line\n")

	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n >= 3 && oversized.Load() >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	hasLate, hasNew, hasAfter, hasTrunc := false, false, false, false
	for _, l := range got {
		if l == "late-old-fd-line" {
			hasLate = true
		}
		if l == "new-file-line" {
			hasNew = true
		}
		if l == "after-oversized" {
			hasAfter = true
		}
		if strings.HasPrefix(l, "XXXX") {
			hasTrunc = true
		}
	}
	if !hasLate || !hasNew || !hasAfter {
		t.Fatalf("missing expected lines (late=%v new=%v after=%v) got=%v", hasLate, hasNew, hasAfter, got)
	}
	if hasTrunc {
		t.Fatalf("oversized line must be discarded, not emitted as truncated prefix: %v", got)
	}
	if oversized.Load() != 1 {
		t.Fatalf("expected 1 oversized line reported, got %d", oversized.Load())
	}
}
