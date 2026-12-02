package dbmaint

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"babylon/internal/store"
)

// seed makes a database whose file is large because versions_json is filled: a database built before that column
// stopped being written.
func seed(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	db, err := store.Open(filepath.Join(home, "babylon.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO osv_advisory(id) VALUES('A')`); err != nil {
		t.Fatal(err)
	}
	pad := strings.Repeat("x", 4000)
	for i := 0; i < 500; i++ {
		if _, err := db.Exec(`INSERT INTO osv_affected(advisory_id,ecosystem,package,versions_json) VALUES('A','Debian:12','p',?)`, pad); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	return home
}

func TestCompactShrinksTheFile(t *testing.T) {
	home := seed(t)
	res, err := Compact(context.Background(), home, func(string) (uint64, error) { return 1 << 40, nil })
	if err != nil {
		t.Fatal(err)
	}
	if res.After >= res.Before/2 {
		t.Fatalf("file did not shrink: %d -> %d", res.Before, res.After)
	}
	// the data survived
	db, err := store.Open(filepath.Join(home, "babylon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n, filled int
	db.QueryRow(`SELECT COUNT(*), COUNT(versions_json) FROM osv_affected`).Scan(&n, &filled)
	if n != 500 || filled != 0 {
		t.Fatalf("rows after compact = %d, still filled = %d", n, filled)
	}
}

func TestCompactRefusesOnLowDiskAndLeavesTheFileAlone(t *testing.T) {
	home := seed(t)
	before := fileBytes(filepath.Join(home, "babylon.db"))
	_, err := Compact(context.Background(), home, func(string) (uint64, error) { return 1000, nil })
	if err == nil || !strings.Contains(err.Error(), "not enough free disk space") {
		t.Fatalf("err = %v", err)
	}
	if got := fileBytes(filepath.Join(home, "babylon.db")); got != before {
		t.Fatalf("file changed on refusal: %d -> %d", before, got)
	}
	_, err = Compact(context.Background(), home, func(string) (uint64, error) { return 0, errors.New("no statfs") })
	if err == nil || !strings.Contains(err.Error(), "skip-space-check") {
		t.Fatalf("unreadable free space must refuse with the flag hint, got %v", err)
	}
}

func TestCompactRefusesWhileAScanRuns(t *testing.T) {
	home := seed(t)
	db, _ := store.Open(filepath.Join(home, "babylon.db"))
	if _, err := db.Exec(`INSERT INTO scan(name,template,targets_json,options_json,status) VALUES('x','t','[]','{}',?)`, store.ScanRunning); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := Compact(context.Background(), home, nil); err == nil || !strings.Contains(err.Error(), "running") {
		t.Fatalf("err = %v", err)
	}
}

func TestCompactNeedsADatabase(t *testing.T) {
	if _, err := Compact(context.Background(), t.TempDir(), nil); err == nil {
		t.Fatal("no database must be an error")
	}
}
