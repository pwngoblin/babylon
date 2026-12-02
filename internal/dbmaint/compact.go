// Package dbmaint holds maintenance operations on the Babylon database that are not part of a scan.
package dbmaint

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"babylon/internal/feeds"
	"babylon/internal/store"
)

// Result is the database file size (including the write-ahead log) before and after a compaction.
type Result struct{ Before, After int64 }

// fileBytes is the on-disk size of the database and its write-ahead log.
func fileBytes(path string) int64 {
	var n int64
	for _, suffix := range []string{"", "-wal"} {
		if fi, err := os.Stat(path + suffix); err == nil {
			n += fi.Size()
		}
	}
	return n
}

// clearDeadColumns empties columns Babylon no longer reads or writes (osv_affected.versions_json: 2 GB on a database
// built before it stopped being filled). It works in id ranges with a checkpoint after each so the write-ahead log stays
// small instead of growing to the size of the table.
func clearDeadColumns(ctx context.Context, db *sql.DB) error {
	var lo, hi sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT MIN(id), MAX(id) FROM osv_affected WHERE versions_json IS NOT NULL`).Scan(&lo, &hi); err != nil {
		return err
	}
	if !lo.Valid {
		return nil
	}
	const step = 200000
	for a := lo.Int64; a <= hi.Int64; a += step {
		if _, err := db.ExecContext(ctx, `UPDATE osv_affected SET versions_json=NULL WHERE id>=? AND id<? AND versions_json IS NOT NULL`, a, a+step); err != nil {
			return err
		}
		if _, err := db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
			return err
		}
	}
	return nil
}

// Compact rebuilds the database file (VACUUM) so space freed by deleted or shrunk rows is returned to the filesystem.
// It first clears columns that are no longer used. VACUUM writes a full copy before swapping it in, so it needs about the database's size in free disk; it holds an
// exclusive lock, so it refuses to run while a scan or a feed update is active. freeBytes reports free space for a
// directory (nil skips the check, for platforms where it cannot be read and for tests).
func Compact(ctx context.Context, home string, freeBytes func(dir string) (uint64, error)) (Result, error) {
	path := filepath.Join(home, "babylon.db")
	if _, err := os.Stat(path); err != nil {
		return Result{}, fmt.Errorf("no database at %s", path)
	}
	if feeds.ReadUpdate(home, time.Now()).Live(time.Now()) {
		return Result{}, errors.New("a feed update is running; wait for it to finish")
	}
	before := fileBytes(path)
	if freeBytes != nil {
		free, err := freeBytes(home)
		if err != nil {
			return Result{}, fmt.Errorf("cannot read free disk space (%v); free the space yourself and use --skip-space-check", err)
		}
		if need := uint64(before) + uint64(before)/10; free < need {
			return Result{}, fmt.Errorf("not enough free disk space: compaction needs about %.1f GB and %.1f GB is free", float64(need)/1e9, float64(free)/1e9)
		}
	}
	db, err := store.Open(path)
	if err != nil {
		return Result{}, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1) // VACUUM needs the only connection; nothing else may hold a read transaction
	st := store.New(db)
	running, err := st.RunningScanIDs(ctx)
	if err != nil {
		return Result{}, err
	}
	if len(running) > 0 {
		return Result{}, fmt.Errorf("scan %d is running; wait for it to finish", running[0])
	}
	if err := clearDeadColumns(ctx, db); err != nil {
		return Result{}, fmt.Errorf("clearing unused columns: %w", err)
	}
	if _, err := db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return Result{}, err
	}
	if _, err := db.ExecContext(ctx, `VACUUM`); err != nil {
		return Result{}, fmt.Errorf("vacuum: %w", err)
	}
	_, _ = db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	return Result{Before: before, After: fileBytes(path)}, nil
}
