package hunt

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Indicator represents one IOC entry from a JSON or CSV feed.
type Indicator struct {
	Value string `json:"value"`
	Tier  string `json:"tier"` // PRIMARY | CONTEXT
	Kind  string `json:"kind"` // ip | domain | string | sha256 | filename
	Note  string `json:"note,omitempty"`
}

// Hit summarizes matches for one indicator in one file without leaking raw log lines.
type Hit struct {
	Indicator      string `json:"indicator"`
	Tier           string `json:"tier"`
	Classification string `json:"classification"` // PRIMARY | CONTEXT | EMBEDDED_ONLY
	File           string `json:"file"`
	Count          int    `json:"count"`
	FirstSeen      string `json:"first_seen,omitempty"`
	LastSeen       string `json:"last_seen,omitempty"`
}

// IncompleteFile records a file that encountered a mid-scan error after partial reading.
type IncompleteFile struct {
	File  string `json:"file"`
	Error string `json:"error"`
}

// Report is the privacy-preserving output of an offline hunt run.
type Report struct {
	ScannedAt    string           `json:"scanned_at"`
	FilesRead    int              `json:"files_read"`
	PrimaryHits  int              `json:"primary_hits"`
	ContextHits  int              `json:"context_hits"`
	EmbeddedOnly int              `json:"embedded_only"`
	NotRead      []string         `json:"not_read"`
	Incomplete   []IncompleteFile `json:"incomplete,omitempty"`
	Hits         []Hit            `json:"hits"`
	ExitCode     int              `json:"exit_code"`
}

// LoadIndicators reads IOC JSON (array or {"indicators": [...]}) or CSV files.
func LoadIndicators(path string) ([]Indicator, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".csv" {
		r := csv.NewReader(strings.NewReader(string(b)))
		rows, err := r.ReadAll()
		if err != nil {
			return nil, err
		}
		var out []Indicator
		for i, row := range rows {
			if len(row) == 0 {
				continue
			}
			val := strings.TrimSpace(row[0])
			if i == 0 && (strings.EqualFold(val, "value") || strings.EqualFold(val, "indicator")) {
				continue
			}
			if val == "" {
				continue
			}
			tier := "PRIMARY"
			if len(row) > 1 && strings.TrimSpace(row[1]) != "" {
				tier = strings.ToUpper(strings.TrimSpace(row[1]))
			}
			kind := "string"
			if len(row) > 2 && strings.TrimSpace(row[2]) != "" {
				kind = strings.ToLower(strings.TrimSpace(row[2]))
			}
			note := ""
			if len(row) > 3 {
				note = strings.TrimSpace(row[3])
			}
			out = append(out, Indicator{Value: val, Tier: tier, Kind: kind, Note: note})
		}
		return out, nil
	}

	var list []Indicator
	if err := json.Unmarshal(b, &list); err == nil {
		return normalizeIndicators(list), nil
	}
	var wrapper struct {
		Indicators []Indicator `json:"indicators"`
	}
	if err := json.Unmarshal(b, &wrapper); err != nil {
		return nil, fmt.Errorf("parse indicators JSON: %w", err)
	}
	return normalizeIndicators(wrapper.Indicators), nil
}

func normalizeIndicators(in []Indicator) []Indicator {
	out := make([]Indicator, 0, len(in))
	for _, ind := range in {
		ind.Value = strings.TrimSpace(ind.Value)
		if ind.Value == "" {
			continue
		}
		if ind.Tier == "" {
			ind.Tier = "PRIMARY"
		} else {
			ind.Tier = strings.ToUpper(strings.TrimSpace(ind.Tier))
		}
		if ind.Kind == "" {
			ind.Kind = "string"
		} else {
			ind.Kind = strings.ToLower(strings.TrimSpace(ind.Kind))
		}
		out = append(out, ind)
	}
	return out
}

func isWordChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

// classifyLineMatch distinguishes exact token-boundary matches from EMBEDDED_ONLY substring coincidences.
func classifyLineMatch(line, needle string) (boundary bool, embedded bool) {
	start := 0
	for {
		idx := strings.Index(line[start:], needle)
		if idx < 0 {
			return boundary, embedded
		}
		pos := start + idx
		end := pos + len(needle)
		leftOK := pos == 0 || !isWordChar(line[pos-1])
		rightOK := end == len(line) || !isWordChar(line[end])
		if leftOK && rightOK {
			boundary = true
		} else {
			embedded = true
		}
		start = pos + len(needle)
	}
}

func extractTimestamp(line string) string {
	// Fast ISO-8601 prefix or bracketed timestamp detector; never returns raw log payload.
	for _, tok := range strings.Fields(line) {
		clean := strings.Trim(tok, "[]\"',")
		if len(clean) >= 19 && clean[4] == '-' && clean[7] == '-' && (clean[10] == 'T' || clean[10] == ' ') {
			return clean
		}
	}
	return ""
}

// Run scans targets (files, directories, .gz, .zip, .tar.gz) offline without following symlinks.
func Run(targets []string, indicators []Indicator) Report {
	rep := Report{
		ScannedAt: time.Now().UTC().Format(time.RFC3339),
		NotRead:   []string{},
		Hits:      []Hit{},
	}

	var scanReader func(displayName, logicalName string, r io.Reader) error
	scanReader = func(displayName, logicalName string, r io.Reader) error {
		rep.FilesRead++
		base := filepath.Base(logicalName)
		// Filename indicators
		for _, ind := range indicators {
			if ind.Kind == "filename" && strings.EqualFold(base, ind.Value) {
				rep.Hits = append(rep.Hits, Hit{
					Indicator:      ind.Value,
					Tier:           ind.Tier,
					Classification: ind.Tier,
					File:           displayName,
					Count:          1,
				})
			}
		}

		hasher := sha256.New()
		tee := io.TeeReader(r, hasher)
		sc := bufio.NewScanner(tee)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)

		type acc struct {
			boundary int
			embedded int
			firstTS  string
			lastTS   string
		}
		perInd := make(map[int]*acc)

		for sc.Scan() {
			line := sc.Text()
			for i, ind := range indicators {
				if ind.Kind == "sha256" || ind.Kind == "filename" {
					continue
				}
				b, e := classifyLineMatch(line, ind.Value)
				if !b && !e {
					continue
				}
				a := perInd[i]
				if a == nil {
					a = &acc{}
					perInd[i] = a
				}
				if b {
					a.boundary++
				} else if e {
					a.embedded++
				}
				if ts := extractTimestamp(line); ts != "" {
					if a.firstTS == "" {
						a.firstTS = ts
					}
					a.lastTS = ts
				}
			}
		}
		scanErr := sc.Err()

		// Always preserve accumulated indicator matches even when a mid-file scanner error occurs.
		for i, a := range perInd {
			ind := indicators[i]
			if a.boundary > 0 {
				rep.Hits = append(rep.Hits, Hit{
					Indicator:      ind.Value,
					Tier:           ind.Tier,
					Classification: ind.Tier,
					File:           displayName,
					Count:          a.boundary,
					FirstSeen:      a.firstTS,
					LastSeen:       a.lastTS,
				})
			} else if a.embedded > 0 {
				rep.Hits = append(rep.Hits, Hit{
					Indicator:      ind.Value,
					Tier:           ind.Tier,
					Classification: "EMBEDDED_ONLY",
					File:           displayName,
					Count:          a.embedded,
					FirstSeen:      a.firstTS,
					LastSeen:       a.lastTS,
				})
			}
		}

		if scanErr != nil {
			rep.Incomplete = append(rep.Incomplete, IncompleteFile{
				File:  displayName,
				Error: scanErr.Error(),
			})
			return scanErr
		}

		// Only evaluate full-file SHA-256 indicators when the entire stream was read completely.
		fileHash := hex.EncodeToString(hasher.Sum(nil))
		for _, ind := range indicators {
			if ind.Kind == "sha256" && strings.EqualFold(fileHash, ind.Value) {
				rep.Hits = append(rep.Hits, Hit{
					Indicator:      ind.Value,
					Tier:           ind.Tier,
					Classification: ind.Tier,
					File:           displayName,
					Count:          1,
				})
			}
		}
		return nil
	}

	scanFile := func(path string) {
		low := strings.ToLower(path)
		if strings.HasSuffix(low, ".tar.gz") || strings.HasSuffix(low, ".tgz") {
			f, err := os.Open(path)
			if err != nil {
				rep.NotRead = append(rep.NotRead, path)
				return
			}
			defer f.Close()
			gz, err := gzip.NewReader(f)
			if err != nil {
				rep.NotRead = append(rep.NotRead, path)
				return
			}
			defer gz.Close()
			tr := tar.NewReader(gz)
			for {
				hdr, err := tr.Next()
				if err == io.EOF {
					break
				}
				if err != nil {
					rep.NotRead = append(rep.NotRead, path)
					return
				}
				if hdr.Typeflag == tar.TypeReg {
					if err := scanReader(path+"::"+hdr.Name, hdr.Name, tr); err != nil {
						rep.NotRead = append(rep.NotRead, path+"::"+hdr.Name)
					}
				}
			}
			return
		}
		if strings.HasSuffix(low, ".gz") {
			f, err := os.Open(path)
			if err != nil {
				rep.NotRead = append(rep.NotRead, path)
				return
			}
			defer f.Close()
			gz, err := gzip.NewReader(f)
			if err != nil {
				rep.NotRead = append(rep.NotRead, path)
				return
			}
			defer gz.Close()
			if err := scanReader(path, path, gz); err != nil {
				rep.NotRead = append(rep.NotRead, path)
			}
			return
		}
		if strings.HasSuffix(low, ".zip") {
			zr, err := zip.OpenReader(path)
			if err != nil {
				rep.NotRead = append(rep.NotRead, path)
				return
			}
			defer zr.Close()
			for _, zf := range zr.File {
				if zf.FileInfo().IsDir() {
					continue
				}
				rc, err := zf.Open()
				if err != nil {
					rep.NotRead = append(rep.NotRead, path+"::"+zf.Name)
					continue
				}
				err = scanReader(path+"::"+zf.Name, zf.Name, rc)
				_ = rc.Close()
				if err != nil {
					rep.NotRead = append(rep.NotRead, path+"::"+zf.Name)
				}
			}
			return
		}
		f, err := os.Open(path)
		if err != nil {
			rep.NotRead = append(rep.NotRead, path)
			return
		}
		defer f.Close()
		if err := scanReader(path, path, f); err != nil {
			rep.NotRead = append(rep.NotRead, path)
		}
	}

	for _, t := range targets {
		info, err := os.Lstat(t)
		if err != nil {
			rep.NotRead = append(rep.NotRead, t)
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			// Never follow symlinks
			continue
		}
		if !info.IsDir() {
			scanFile(t)
			continue
		}
		_ = filepath.WalkDir(t, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				rep.NotRead = append(rep.NotRead, p)
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			if !d.IsDir() {
				scanFile(p)
			}
			return nil
		})
	}

	for _, h := range rep.Hits {
		switch h.Classification {
		case "PRIMARY":
			rep.PrimaryHits++
		case "CONTEXT":
			rep.ContextHits++
		case "EMBEDDED_ONLY":
			rep.EmbeddedOnly++
		}
	}
	switch {
	case rep.PrimaryHits > 0:
		rep.ExitCode = 1
	case len(rep.NotRead) > 0 || len(rep.Incomplete) > 0:
		rep.ExitCode = 3
	default:
		rep.ExitCode = 0
	}
	return rep
}
