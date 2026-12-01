// Package backup archives and restores a Babylon home directory: the database (scan history, triage, assets,
// feeds), the host-key pins, scope file, notify config, check packs and audit rules. Nuclei templates are left
// out (re-downloadable), raw scan output only with WithRaw. The archive can hold a webhook secret, so it is
// written 0600 and never overwrites an existing file.
package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"database/sql"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"babylon/internal/store"
)

const dbName = "babylon.db"

// small top-level files that make up the user's configuration.
var configFiles = []string{"known_hosts", "scope.txt", "notify.yaml"}
var configDirs = []string{"checks", "audits"}

// Result says what went into an archive.
type Result struct {
	Files int
	Bytes int64
}

// Create writes a gzip tar of home to dest. The database is copied with VACUUM INTO, which gives a consistent
// snapshot even while a scan or feed update is writing.
func Create(ctx context.Context, home, dest string, withRaw bool) (*Result, error) {
	dbPath := filepath.Join(home, dbName)
	if _, err := os.Stat(dbPath); err != nil {
		return nil, fmt.Errorf("no database at %s: nothing to back up", dbPath)
	}
	out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create %s (it must not exist yet): %w", dest, err)
	}
	ok := false
	defer func() {
		out.Close()
		if !ok {
			os.Remove(dest)
		}
	}()

	tmp, err := os.MkdirTemp(filepath.Dir(dest), ".babylon-backup-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	snap := filepath.Join(tmp, dbName)
	if err := vacuumInto(ctx, dbPath, snap); err != nil {
		return nil, fmt.Errorf("snapshot database: %w", err)
	}

	gz := gzip.NewWriter(out)
	tw := tar.NewWriter(gz)
	res := &Result{}
	add := func(name, path string) error {
		fi, err := os.Stat(path)
		if err != nil {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		if err := tw.WriteHeader(&tar.Header{Name: filepath.ToSlash(name), Mode: int64(fi.Mode().Perm()), Size: fi.Size(), ModTime: fi.ModTime(), Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		n, err := io.Copy(tw, f)
		res.Files++
		res.Bytes += n
		return err
	}
	if err := add(dbName, snap); err != nil {
		return nil, err
	}
	for _, n := range configFiles {
		if _, err := os.Stat(filepath.Join(home, n)); err == nil {
			if err := add(n, filepath.Join(home, n)); err != nil {
				return nil, err
			}
		}
	}
	dirs := configDirs
	if withRaw {
		dirs = append(append([]string(nil), dirs...), "scans")
	}
	for _, d := range dirs {
		root := filepath.Join(home, d)
		err := filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				if os.IsNotExist(err) {
					return nil
				}
				return err
			}
			if !e.Type().IsRegular() { // symlinks and specials are never followed or stored
				return nil
			}
			rel, err := filepath.Rel(home, p)
			if err != nil {
				return err
			}
			return add(rel, p)
		})
		if err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	ok = true
	return res, out.Sync()
}

func vacuumInto(ctx context.Context, dbPath, to string) error {
	db, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(30000)&mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	_, err = db.ExecContext(ctx, "VACUUM INTO ?", to)
	return err
}

// Restore unpacks an archive into home. It refuses to touch a home that already has a database, rejects any
// entry that would land outside home, and opens the restored database once to apply migrations and verify it.
// maxRestoreFile caps one restored file (the feed database is the largest; a real one is well under this).
var maxRestoreFile int64 = 32 << 30

func Restore(archive, home string) (*Result, error) {
	if _, err := os.Stat(filepath.Join(home, dbName)); err == nil {
		return nil, fmt.Errorf("%s already has a database; restore into an empty directory (move the old one away first)", home)
	}
	f, err := os.Open(archive)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("not a Babylon backup: %w", err)
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		return nil, err
	}
	absHome, err := filepath.Abs(home)
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	res := &Result{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("unexpected entry %q (only regular files are allowed)", h.Name)
		}
		target := filepath.Join(absHome, filepath.FromSlash(h.Name))
		if rel, err := filepath.Rel(absHome, target); err != nil || rel == "." || strings.HasPrefix(rel, "..") {
			return nil, fmt.Errorf("entry %q escapes the data directory", h.Name)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return nil, err
		}
		mode := os.FileMode(h.Mode).Perm() & 0o700 // never group/world readable
		w, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return nil, err
		}
		// Bounded: a crafted archive must not be able to fill the disk with a tiny gzip bomb.
		n, err := io.Copy(w, io.LimitReader(tr, maxRestoreFile+1))
		w.Close()
		if err != nil {
			return nil, err
		}
		if n > maxRestoreFile {
			return nil, fmt.Errorf("entry %q is larger than the %d GiB restore limit", h.Name, maxRestoreFile>>30)
		}
		res.Files++
		res.Bytes += n
	}
	dbPath := filepath.Join(absHome, dbName)
	if _, err := os.Stat(dbPath); err != nil {
		return nil, fmt.Errorf("archive has no %s", dbName)
	}
	db, err := store.Open(dbPath)
	if err != nil {
		return nil, fmt.Errorf("restored database does not open: %w", err)
	}
	var check string
	err = db.QueryRow("PRAGMA quick_check").Scan(&check)
	db.Close()
	if err != nil || check != "ok" {
		return nil, fmt.Errorf("restored database failed its integrity check: %v %s", err, check)
	}
	return res, nil
}
