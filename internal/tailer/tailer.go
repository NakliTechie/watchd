package tailer

import (
	"bufio"
	"compress/gzip"
	"context"
	"io"
	"os"
	"strings"
	"syscall"
	"time"
)

const maxTailLineBytes = 1024 * 1024 // 1 MiB hard cap per live log line

// ReplayFile reads a plain or .gz file line-by-line (for offline verification / CI tests).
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
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		onLine(sc.Text())
	}
	return sc.Err()
}

// Tail follows a live log file from EOF, preserving partial lines across reads,
// bounding line memory, and handling logrotate (inode change) and truncation.
func Tail(ctx context.Context, path string, onLine func(string)) {
	var f *os.File
	var reader *bufio.Reader
	var curInode uint64
	var offset int64
	var partial strings.Builder

	openFile := func(seekEnd bool) bool {
		nf, err := os.Open(path)
		if err != nil {
			return false
		}
		st, err := nf.Stat()
		if err != nil {
			_ = nf.Close()
			return false
		}
		if f != nil {
			_ = f.Close()
		}
		f = nf
		curInode = fileInode(st)
		partial.Reset()
		if seekEnd {
			offset, _ = f.Seek(0, io.SeekEnd)
		} else {
			offset = 0
		}
		reader = bufio.NewReaderSize(f, 128*1024)
		return true
	}

	openFile(true)
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	defer func() {
		if f != nil {
			_ = f.Close()
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if f == nil {
				openFile(false)
				continue
			}
			for {
				if ctx.Err() != nil {
					return
				}
				slice, err := reader.ReadSlice('\n')
				if len(slice) > 0 {
					offset += int64(len(slice))
					if partial.Len() < maxTailLineBytes {
						remaining := maxTailLineBytes - partial.Len()
						if len(slice) > remaining {
							partial.Write(slice[:remaining])
						} else {
							partial.Write(slice)
						}
					}
					if err != bufio.ErrBufferFull && slice[len(slice)-1] == '\n' {
						onLine(strings.TrimRight(partial.String(), "\r\n"))
						partial.Reset()
					}
				}
				if err == bufio.ErrBufferFull {
					continue
				}
				if err != nil {
					break
				}
			}
			st, err := os.Stat(path)
			if err != nil {
				continue
			}
			if fileInode(st) != curInode || st.Size() < offset {
				if partial.Len() > 0 {
					onLine(strings.TrimRight(partial.String(), "\r\n"))
					partial.Reset()
				}
				openFile(false)
			}
		}
	}
}

func fileInode(st os.FileInfo) uint64 {
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		return sys.Ino
	}
	return 0
}
