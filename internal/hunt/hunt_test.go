package hunt

import (
	"archive/zip"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func TestHuntClassificationsArchivesAndExitCodes(t *testing.T) {
	dir := t.TempDir()

	indCSV := filepath.Join(dir, "indicators.csv")
	if err := os.WriteFile(indCSV, []byte("value,tier,kind,note\n198.51.100.77,PRIMARY,ip,c2\nshared-cdn.example,CONTEXT,domain,shared\nabc123,PRIMARY,string,token\n"), 0640); err != nil {
		t.Fatal(err)
	}
	inds, err := LoadIndicators(indCSV)
	if err != nil || len(inds) != 3 {
		t.Fatalf("LoadIndicators failed: err=%v len=%d", err, len(inds))
	}

	// Plain log with PRIMARY hit + EMBEDDED_ONLY hit
	plainLog := filepath.Join(dir, "access.log")
	if err := os.WriteFile(plainLog, []byte("2026-12-29T10:00:00Z GET /x from 198.51.100.77\n2026-12-29T10:05:00Z blob=ZZZabc123YYY\n"), 0640); err != nil {
		t.Fatal(err)
	}

	// Gzipped log with CONTEXT hit
	gzLog := filepath.Join(dir, "waf.log.gz")
	gf, err := os.Create(gzLog)
	if err != nil {
		t.Fatal(err)
	}
	gw := gzip.NewWriter(gf)
	_, _ = gw.Write([]byte("2026-12-29T11:00:00Z host=shared-cdn.example\n"))
	_ = gw.Close()
	_ = gf.Close()

	// Zip archive with PRIMARY hit
	zipPath := filepath.Join(dir, "bundle.zip")
	zf, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(zf)
	w, err := zw.Create("inner.log")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("2026-12-29T12:00:00Z src=198.51.100.77\n"))
	_ = zw.Close()
	_ = zf.Close()

	rep := Run([]string{plainLog, gzLog, zipPath}, inds)
	if rep.ExitCode != 1 {
		t.Fatalf("expected exit code 1 for PRIMARY hits, got %d (%+v)", rep.ExitCode, rep)
	}
	if rep.PrimaryHits != 2 || rep.ContextHits != 1 || rep.EmbeddedOnly != 1 {
		t.Fatalf("unexpected counts: primary=%d context=%d embedded=%d", rep.PrimaryHits, rep.ContextHits, rep.EmbeddedOnly)
	}

	// Unread target with zero PRIMARY hits must return exit code 3
	repMissing := Run([]string{filepath.Join(dir, "missing.log")}, inds)
	if repMissing.ExitCode != 3 || len(repMissing.NotRead) != 1 {
		t.Fatalf("expected exit code 3 for NOT_READ, got %+v", repMissing)
	}

	// Clean file returns exit code 0
	cleanLog := filepath.Join(dir, "clean.log")
	_ = os.WriteFile(cleanLog, []byte("2026-12-29T12:00:00Z ok\n"), 0640)
	repClean := Run([]string{cleanLog}, inds)
	if repClean.ExitCode != 0 {
		t.Fatalf("expected exit code 0 for clean log, got %d", repClean.ExitCode)
	}
}
