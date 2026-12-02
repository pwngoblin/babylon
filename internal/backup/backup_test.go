package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"babylon/internal/store"
)

func seed(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	db, err := store.Open(filepath.Join(home, "babylon.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO feed_state(name,version,fetched_at,record_count) VALUES('kev','v1','2026-01-01T00:00:00Z',5)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	os.WriteFile(filepath.Join(home, "notify.yaml"), []byte("url: https://secret\n"), 0o600)
	os.WriteFile(filepath.Join(home, "known_hosts"), []byte("h key\n"), 0o600)
	os.MkdirAll(filepath.Join(home, "audits"), 0o700)
	os.WriteFile(filepath.Join(home, "audits", "a.yaml"), []byte("schema: 1\n"), 0o600)
	os.MkdirAll(filepath.Join(home, "nuclei-templates"), 0o700)
	os.WriteFile(filepath.Join(home, "nuclei-templates", "big.yaml"), []byte("x"), 0o600)
	os.MkdirAll(filepath.Join(home, "scans"), 0o700)
	os.WriteFile(filepath.Join(home, "scans", "raw.xml"), []byte("<x/>"), 0o600)
	return home
}

func TestBackupRoundTrip(t *testing.T) {
	home := seed(t)
	dest := filepath.Join(t.TempDir(), "b.tgz")
	res, err := Create(context.Background(), home, dest, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.Files != 4 { // db, known_hosts, notify.yaml, audits/a.yaml
		t.Fatalf("files = %d", res.Files)
	}
	if fi, _ := os.Stat(dest); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 { // Windows has no unix modes
		t.Errorf("archive mode %v", fi.Mode())
	}
	// never overwrites
	if _, err := Create(context.Background(), home, dest, false); err == nil {
		t.Error("overwrote an existing archive")
	}
	newHome := filepath.Join(t.TempDir(), "moved")
	if _, err := Restore(dest, newHome); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(newHome, "babylon.db"))
	if err != nil {
		t.Fatal(err)
	}
	var n int
	db.QueryRow(`SELECT record_count FROM feed_state WHERE name='kev'`).Scan(&n)
	db.Close()
	if n != 5 {
		t.Errorf("restored kev records = %d", n)
	}
	for _, p := range []string{"notify.yaml", "audits/a.yaml", "known_hosts"} {
		fi, err := os.Stat(filepath.Join(newHome, p))
		if err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0) {
			t.Errorf("%s: %v %v", p, err, fi)
		}
	}
	for _, p := range []string{"nuclei-templates", "scans"} {
		if _, err := os.Stat(filepath.Join(newHome, p)); err == nil {
			t.Errorf("%s must not be in a default backup", p)
		}
	}
	// restore refuses a home that already has data
	if _, err := Restore(dest, newHome); err == nil {
		t.Error("restored over an existing database")
	}
	// raw output is opt-in
	d2 := filepath.Join(t.TempDir(), "raw.tgz")
	r2, err := Create(context.Background(), home, d2, true)
	if err != nil || r2.Files != 5 {
		t.Fatalf("with raw: %v %+v", err, r2)
	}
}

func TestRestoreRejectsTraversal(t *testing.T) {
	arc := filepath.Join(t.TempDir(), "evil.tgz")
	f, _ := os.Create(arc)
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "../escape.txt", Mode: 0o600, Size: 1, Typeflag: tar.TypeReg})
	tw.Write([]byte("x"))
	tw.Close()
	gz.Close()
	f.Close()
	parent := t.TempDir()
	home := filepath.Join(parent, "h")
	if _, err := Restore(arc, home); err == nil {
		t.Fatal("path traversal accepted")
	}
	if _, err := os.Stat(filepath.Join(parent, "escape.txt")); err == nil {
		t.Fatal("file escaped the data directory")
	}
}

func TestRestoreRefusesAnOversizedEntry(t *testing.T) {
	old := maxRestoreFile
	maxRestoreFile = 16
	defer func() { maxRestoreFile = old }()
	arc := filepath.Join(t.TempDir(), "big.tgz")
	f, _ := os.Create(arc)
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	body := make([]byte, 64)
	tw.WriteHeader(&tar.Header{Name: "babylon.db", Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg})
	tw.Write(body)
	tw.Close()
	gz.Close()
	f.Close()
	if _, err := Restore(arc, filepath.Join(t.TempDir(), "h")); err == nil {
		t.Fatal("an entry over the limit was restored")
	}
}

// The secrets file (the NVD API key) must never travel in a backup: the archive is meant to be moved and shared.
func TestBackupLeavesOutTheSecretsFile(t *testing.T) {
	home := seed(t)
	if err := os.WriteFile(filepath.Join(home, "secrets.json"), []byte(`{"nvd_api_key":"do-not-archive-me"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "b.tgz")
	if _, err := Create(context.Background(), home, dest, true); err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(dest)
	defer f.Close()
	gz, _ := gzip.NewReader(f)
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		if strings.Contains(h.Name, "secrets") {
			t.Fatalf("%s is in the backup", h.Name)
		}
		b, _ := io.ReadAll(tr)
		if bytes.Contains(b, []byte("do-not-archive-me")) {
			t.Fatalf("the key is inside %s", h.Name)
		}
	}
}
