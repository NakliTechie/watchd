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
	defaultMaxBytesPerPoll = 8 * 1024 * 1024
	defaultMaxLinesPerPoll = 4096
)

var (
	globalOversizedLines    atomic.Int64
	globalDrainingEvictions atomic.Int64
	globalTruncatedLines    atomic.Int64
)

// OversizedLinesCount returns the total number of live log lines discarded for exceeding MaxLineBytes.
func OversizedLinesCount() int64 {
	return globalOversizedLines.Load()
}

// DrainingEvictionsCount returns the number of rotated descriptors evicted early due to draining queue saturation.
func DrainingEvictionsCount() int64 {
	return globalDrainingEvictions.Load()
}

// TruncatedLinesCount returns the number of trailing unterminated or oversized partial records closed on rotation drain expiry/eviction.
func TruncatedLinesCount() int64 {
	return globalTruncatedLines.Load()
}

// TailOptions configures optional diagnostics and timing for TailWithOptions.
type TailOptions struct {
	PollInterval    time.Duration
	DrainGrace      time.Duration
	MaxLineBytes    int
	MaxBytesPerPoll int
	MaxLinesPerPoll int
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
	lastWriteAt    time.Time
}

func (s *fdStream) close() {
	if s != nil && s.f != nil {
		_ = s.f.Close()
		s.f = nil
	}
}

// recordConsumedBytes updates the 64-byte fingerprint directly from bytes actually consumed
// by the reader, never by re-reading the file after callbacks (preventing copy-truncate races).
func (s *fdStream) recordConsumedBytes(chunk []byte) {
	if len(chunk) == 0 {
		return
	}
	if len(chunk) >= fingerprintWindowBytes {
		tail := chunk[len(chunk)-fingerprintWindowBytes:]
		s.fpBytes = append(s.fpBytes[:0], tail...)
	} else {
		combined := len(s.fpBytes) + len(chunk)
		if combined > fingerprintWindowBytes {
			drop := combined - fingerprintWindowBytes
			copy(s.fpBytes, s.fpBytes[drop:])
			s.fpBytes = s.fpBytes[:len(s.fpBytes)-drop]
		}
		s.fpBytes = append(s.fpBytes, chunk...)
	}
	s.fpOffset = s.offset - int64(len(s.fpBytes))
}

// initFingerprintFromFile seeds the fingerprint ONLY when opening a file directly at EOF.
func (s *fdStream) initFingerprintFromFile() {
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

func (s *fdStream) readAvailable(ctx context.Context, path string, maxLineBytes, maxBytesPerPoll, maxLinesPerPoll int, onLine func(string), onOversized func(string, int)) int {
	if s == nil || s.reader == nil {
		return 0
	}
	linesRead := 0
	bytesRead := 0
	for {
		if ctx.Err() != nil {
			return linesRead
		}
		if (maxBytesPerPoll > 0 && bytesRead >= maxBytesPerPoll) || (maxLinesPerPoll > 0 && linesRead >= maxLinesPerPoll) {
			break
		}
		// Before issuing a new underlying read syscall after callbacks have run, verify the
		// consumed fingerprint still matches the FD so mid-callback copy-truncate resets cleanly.
		if s.reader.Buffered() == 0 && len(s.fpBytes) > 0 && s.fingerprintChanged() {
			if !s.resetToStart() {
				break
			}
		}
		slice, err := s.reader.ReadSlice('\n')
		if len(slice) > 0 {
			s.offset += int64(len(slice))
			bytesRead += len(slice)
			s.lastWriteAt = time.Now()
			// Update fingerprint strictly from consumed bytes BEFORE invoking onLine.
			s.recordConsumedBytes(slice)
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
			} else if s.partial.Len()+len(slice) > maxLineBytes {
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
	maxBytesPerPoll := opts.MaxBytesPerPoll
	if maxBytesPerPoll <= 0 {
		maxBytesPerPoll = defaultMaxBytesPerPoll
	}
	maxLinesPerPoll := opts.MaxLinesPerPoll
	if maxLinesPerPoll <= 0 {
		maxLinesPerPoll = defaultMaxLinesPerPoll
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
			s.initFingerprintFromFile()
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
					old.readAvailable(ctx, path, maxBytes, maxBytesPerPoll, maxLinesPerPoll, onLine, opts.OnOversizedLine)
					if now.After(old.drainUntil) {
						if old.oversized || old.partial.Len() > 0 {
							globalTruncatedLines.Add(1)
						}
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
						evicted := draining[0]
						globalDrainingEvictions.Add(1)
						if evicted.oversized || evicted.partial.Len() > 0 {
							globalTruncatedLines.Add(1)
						}
						evicted.close()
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

			// 3. Read bounded chunk of new lines from active FD so continuous writers never starve rotation checks.
			active.readAvailable(ctx, path, maxBytes, maxBytesPerPoll, maxLinesPerPoll, onLine, opts.OnOversizedLine)
		}
	}
}

func fileInode(st os.FileInfo) uint64 {
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		return sys.Ino
	}
	return 0
}
