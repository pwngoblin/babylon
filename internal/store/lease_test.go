package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestLeaseExcludesASecondOwnerUntilItExpires(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "l.db"))
	if err != nil {
		t.Fatal(err)
	}
	s := New(db)
	defer s.Close()
	ctx := context.Background()
	now := time.Now()

	if err := s.TouchLease(ctx, 7, "cli", now); err != nil {
		t.Fatal(err)
	}
	if err := s.TouchLease(ctx, 7, "cli", now.Add(10*time.Second)); err != nil {
		t.Fatalf("the owner must be able to refresh: %v", err)
	}
	if err := s.TouchLease(ctx, 7, "web", now.Add(15*time.Second)); !errors.Is(err, ErrLeaseHeld) {
		t.Fatalf("a second owner must be refused while the lease is live, got %v", err)
	}
	if got := s.LeaseOwner(ctx, 7, now.Add(15*time.Second)); got != "cli" {
		t.Fatalf("owner = %q", got)
	}
	// A crashed owner stops refreshing: after the TTL the lease is gone and another process may take over.
	late := now.Add(10*time.Second + LeaseTTL + time.Second)
	if got := s.LeaseOwner(ctx, 7, late); got != "" {
		t.Fatalf("an expired lease must not count, got %q", got)
	}
	if err := s.TouchLease(ctx, 7, "web", late); err != nil {
		t.Fatalf("takeover after expiry: %v", err)
	}
	s.ReleaseLease(ctx, 7, "cli") // not the owner any more: must not drop web's lease
	if s.LeaseOwner(ctx, 7, late) != "web" {
		t.Fatal("release by a non-owner removed the lease")
	}
	s.ReleaseLease(ctx, 7, "web")
	if s.LeaseOwner(ctx, 7, late) != "" {
		t.Fatal("release did not clear the lease")
	}
}
