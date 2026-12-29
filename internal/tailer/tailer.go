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

// Tail follows a live log file from EOF, handling logrotate (inode change) and truncation.
func Tail(ctx context.Context, path string, onLine func(string)) {
	var f *os.File
	var reader *bufio.Reader
	var curInode uint64
	var offset int64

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
				line, err := reader.ReadString('\n')
				if len(line) > 0 {
					offset += int64(len(line))
					onLine(strings.TrimRight(line, "\r\n"))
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
