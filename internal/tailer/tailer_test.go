package tailer

import (
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestReplayFilePlainAndGzip(t *testing.T) {
	dir := t.TempDir()

	plain := filepath.Join(dir, "sample.log")
	if err := os.WriteFile(plain, []byte("line1\nline2\nline3\n"), 0644); err != nil {
		t.Fatal(err)
	}
	var got []string
	if err := ReplayFile(plain, func(s string) { got = append(got, s) }); err != nil {
		t.Fatalf("ReplayFile plain failed: %v", err)
	}
	if len(got) != 3 || got[0] != "line1" || got[2] != "line3" {
		t.Fatalf("unexpected plain lines: %v", got)
	}

	gzPath := filepath.Join(dir, "sample.log.gz")
	f, err := os.Create(gzPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	_, _ = zw.Write([]byte("gz1\ngz2\n"))
	_ = zw.Close()
	_ = f.Close()

	var gotGZ []string
	if err := ReplayFile(gzPath, func(s string) { gotGZ = append(gotGZ, s) }); err != nil {
		t.Fatalf("ReplayFile gz failed: %v", err)
	}
	if len(gotGZ) != 2 || gotGZ[0] != "gz1" || gotGZ[1] != "gz2" {
		t.Fatalf("unexpected gz lines: %v", gotGZ)
	}
}

func TestTailFollowsAppendsTruncationAndRotation(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "app.log")
	if err := os.WriteFile(logPath, []byte("pre-existing\n"), 0644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var lines []string
	done := make(chan struct{})
	go func() {
		defer close(done)
		Tail(ctx, logPath, func(s string) {
			mu.Lock()
			lines = append(lines, s)
			mu.Unlock()
		})
	}()

	waitForCount := func(want int) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			n := len(lines)
			mu.Unlock()
			if n >= want {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		mu.Lock()
		defer mu.Unlock()
		t.Fatalf("timed out waiting for %d tailed lines; got %d: %v", want, len(lines), lines)
	}

	// Give Tail a moment to open and seek to EOF
	time.Sleep(350 * time.Millisecond)

	// 1. Append new line
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("appended-1\n")
	_ = f.Close()
	waitForCount(1)

	// 2. Rotate (rename + create new inode)
	if err := os.Rename(logPath, filepath.Join(dir, "app.log.1")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, []byte("after-rotate\n"), 0644); err != nil {
		t.Fatal(err)
	}
	waitForCount(2)

	// 3. Truncate in place
	if err := os.WriteFile(logPath, []byte("a\n"), 0644); err != nil {
		t.Fatal(err)
	}
	waitForCount(3)

	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if lines[0] != "appended-1" || lines[1] != "after-rotate" || lines[2] != "a" {
		t.Fatalf("unexpected tailed sequence: %v", lines)
	}
}
