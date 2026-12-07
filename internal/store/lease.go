package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// LeaseTTL is how long a lease stays valid without a refresh. Owners refresh well inside it.
const LeaseTTL = 30 * time.Second

// TouchLease claims or refreshes the lease on a scan for owner. It fails with ErrLeaseHeld when a different owner
// refreshed it within LeaseTTL, so two processes never run the same scan.
func (s *Store) TouchLease(ctx context.Context, scanID int64, owner string, now time.Time) error {
	return s.W.Do(ctx, func(tx *sql.Tx) error {
		var cur string
		var beat int64
		err := tx.QueryRow(`SELECT owner, beat FROM scan_lease WHERE scan_id=?`, scanID).Scan(&cur, &beat)
		if err == nil && cur != owner && now.Unix()-beat < int64(LeaseTTL.Seconds()) {
			return ErrLeaseHeld
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		_, err = tx.Exec(`INSERT INTO scan_lease(scan_id, owner, beat) VALUES(?,?,?)
			ON CONFLICT(scan_id) DO UPDATE SET owner=excluded.owner, beat=excluded.beat`, scanID, owner, now.Unix())
		return err
	})
}

// ErrLeaseHeld means another live process is running the scan.
var ErrLeaseHeld = errors.New("scan is running in another process")

// ReleaseLease drops the lease if owner still holds it.
func (s *Store) ReleaseLease(ctx context.Context, scanID int64, owner string) {
	_, _ = s.DB.ExecContext(ctx, `DELETE FROM scan_lease WHERE scan_id=? AND owner=?`, scanID, owner)
}

// LeaseOwner returns the owner of a live lease on the scan ("" when none or expired).
func (s *Store) LeaseOwner(ctx context.Context, scanID int64, now time.Time) string {
	var owner string
	var beat int64
	if err := s.DB.QueryRowContext(ctx, `SELECT owner, beat FROM scan_lease WHERE scan_id=?`, scanID).Scan(&owner, &beat); err != nil {
		return ""
	}
	if now.Unix()-beat >= int64(LeaseTTL.Seconds()) {
		return ""
	}
	return owner
}
