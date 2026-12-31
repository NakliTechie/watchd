package tailer

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// MaxLineBytes is the shared maximum record size (4 MiB) enforced by both ReplayFile and Tail.
const MaxLineBytes = 4 * 1024 * 1024

const (
	fingerprintWindowBytes = 64
	rotationDrainGrace     = 2 * time.Second
)

var globalOversizedLines atomic.Int64

// OversizedLinesCount returns the total number of live log lines discarded for exceeding MaxLineBytes.
func OversizedLinesCount() int64 {
	return globalOversizedLines.Load()
}

// TailOptions configures optional diagnostics and timing for TailWithOptions.
type TailOptions struct {
	PollInterval    time.Duration
	DrainGrace      time.Duration
	MaxLineBytes    int
	OnOversizedLine func(path string, droppedBytes int)
}

// ReplayFile reads a plain or .gz file line-by-line (for offline verification / CI tests)
// using the shared MaxLineBytes limit.
func ReplayFile(path string, onLine func(string)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	var r io.Reader = f
	if strings.HasSuffix(strings.ToLower(path), ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer gz.Close()
		r = gz
	}

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), MaxLineBytes)
	for sc.Scan() {
		onLine(sc.Text())
	}
	return sc.Err()
}

type fdStream struct {
	f              *os.File
	reader         *bufio.Reader
	inode          uint64
	offset         int64
	partial        strings.Builder
	oversized      bool
	oversizedBytes int
	fpOffset       int64
	fpBytes        []byte
	drainUntil     time.Time
}

func (s *fdStream) close() {
	if s != nil && s.f != nil {
		_ = s.f.Close()
		s.f = nil
	}
}

func (s *fdStream) updateFingerprint() {
	if s.f == nil || s.offset <= 0 {
		s.fpOffset = 0
		s.fpBytes = nil
		return
	}
	n := int64(fingerprintWindowBytes)
	if s.offset < n {
		n = s.offset
	}
	fpOff := s.offset - n
	buf := make([]byte, n)
	readN, err := s.f.ReadAt(buf, fpOff)
	if readN > 0 && (err == nil || err == io.EOF) {
		s.fpOffset = fpOff
		s.fpBytes = buf[:readN]
	}
}

func (s *fdStream) fingerprintChanged() bool {
	if s.f == nil || len(s.fpBytes) == 0 {
		return false
	}
	buf := make([]byte, len(s.fpBytes))
	readN, err := s.f.ReadAt(buf, s.fpOffset)
	if err != nil && err != io.EOF {
		return true
	}
	if readN != len(s.fpBytes) {
		return true
	}
	return !bytes.Equal(buf, s.fpBytes)
}

func (s *fdStream) resetToStart() bool {
	if s.f == nil {
		return false
	}
	if _, err := s.f.Seek(0, io.SeekStart); err != nil {
		return false
	}
	s.offset = 0
	s.partial.Reset()
	s.oversized = false
	s.oversizedBytes = 0
	s.fpOffset = 0
	s.fpBytes = nil
	s.reader = bufio.NewReaderSize(s.f, 128*1024)
	return true
}

func (s *fdStream) readAvailable(ctx context.Context, path string, maxBytes int, onLine func(string), onOversized func(string, int)) int {
	if s == nil || s.reader == nil {
		return 0
	}
	linesRead := 0
	for {
		if ctx.Err() != nil {
			return linesRead
		}
		slice, err := s.reader.ReadSlice('\n')
		if len(slice) > 0 {
			s.offset += int64(len(slice))
			hasNL := err != bufio.ErrBufferFull && slice[len(slice)-1] == '\n'

			if s.oversized {
				s.oversizedBytes += len(slice)
				if hasNL {
					globalOversizedLines.Add(1)
					if onOversized != nil {
						onOversized(path, s.oversizedBytes)
					}
					s.oversized = false
					s.oversizedBytes = 0
					s.partial.Reset()
				}
			} else if s.partial.Len()+len(slice) > maxBytes {
				// Enter oversized-line state: drop the entire line rather than emitting a truncated prefix.
				s.oversized = true
				s.oversizedBytes = s.partial.Len() + len(slice)
				s.partial.Reset()
				if hasNL {
					globalOversizedLines.Add(1)
					if onOversized != nil {
						onOversized(path, s.oversizedBytes)
					}
					s.oversized = false
					s.oversizedBytes = 0
				}
			} else {
				s.partial.Write(slice)
				if hasNL {
					onLine(strings.TrimRight(s.partial.String(), "\r\n"))
					s.partial.Reset()
					linesRead++
				}
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			break
		}
	}
	s.updateFingerprint()
	return linesRead
}

// Tail follows a live log file from EOF, preserving partial lines across reads,
// enforcing MaxLineBytes (discarding oversized records cleanly), detecting copy-truncate
// regrowth via content fingerprinting, and draining rotated descriptors during a grace window.
func Tail(ctx context.Context, path string, onLine func(string)) {
	TailWithOptions(ctx, path, onLine, TailOptions{})
}

// TailWithOptions runs Tail with customizable polling, grace period, and oversized-line callback.
func TailWithOptions(ctx context.Context, path string, onLine func(string), opts TailOptions) {
	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = 250 * time.Millisecond
	}
	drainGrace := opts.DrainGrace
	if drainGrace <= 0 {
		drainGrace = rotationDrainGrace
	}
	maxBytes := opts.MaxLineBytes
	if maxBytes <= 0 {
		maxBytes = MaxLineBytes
	}

	var active *fdStream
	var draining []*fdStream

	openStream := func(seekEnd bool) *fdStream {
		nf, err := os.Open(path)
		if err != nil {
			return nil
		}
		st, err := nf.Stat()
		if err != nil {
			_ = nf.Close()
			return nil
		}
		s := &fdStream{
			f:     nf,
			inode: fileInode(st),
		}
		if seekEnd {
			s.offset, _ = nf.Seek(0, io.SeekEnd)
			s.updateFingerprint()
		}
		s.reader = bufio.NewReaderSize(nf, 128*1024)
		return s
	}

	active = openStream(true)
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	defer func() {
		active.close()
		for _, d := range draining {
			d.close()
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := time.Now()

			// 1. Drain any previously rotated descriptors still within their grace window.
			if len(draining) > 0 {
				kept := draining[:0]
				for _, old := range draining {
					old.readAvailable(ctx, path, maxBytes, onLine, opts.OnOversizedLine)
					if now.After(old.drainUntil) {
						if !old.oversized && old.partial.Len() > 0 {
							onLine(strings.TrimRight(old.partial.String(), "\r\n"))
							old.partial.Reset()
						}
						old.close()
					} else {
						kept = append(kept, old)
					}
				}
				draining = kept
			}

			if active == nil {
				active = openStream(false)
				if active == nil {
					continue
				}
			}

			// 2. Check inode change and copy-truncate BEFORE reading from active FD.
			if st, err := os.Stat(path); err == nil {
				if fileInode(st) != active.inode {
					// File was rotated: keep old FD draining for late writes while opening replacement.
					active.drainUntil = now.Add(drainGrace)
					draining = append(draining, active)
					if len(draining) > 4 {
						draining[0].close()
						draining = draining[1:]
					}
					active = openStream(false)
					if active == nil {
						continue
					}
				} else if st.Size() < active.offset || active.fingerprintChanged() {
					// File was truncated (possibly followed by rapid regrowth past previous offset).
					active.resetToStart()
				}
			}

			// 3. Read new lines from active FD.
			active.readAvailable(ctx, path, maxBytes, onLine, opts.OnOversizedLine)
		}
	}
}

func fileInode(st os.FileInfo) uint64 {
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		return sys.Ino
	}
	return 0
}
