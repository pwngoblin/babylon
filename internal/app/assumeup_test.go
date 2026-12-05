package app

import (
	"context"
	"strings"
	"testing"

	"babylon/internal/store"
)

func TestAssumeUpIsCappedAndPersisted(t *testing.T) {
	a, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	ctx := context.Background()

	if _, err := a.Create(ctx, Request{Targets: []string{"10.0.0.0/16"}, AssumeUp: true}); err == nil || !strings.Contains(err.Error(), "limited to") {
		t.Fatalf("a /16 without discovery must be refused, got %v", err)
	}
	if _, err := a.Create(ctx, Request{Targets: []string{"10.0.0.0/16"}}); err != nil {
		t.Fatalf("the same range with discovery on must still be allowed: %v", err)
	}
	id, err := a.Create(ctx, Request{Targets: []string{"10.0.0.0/24"}, AssumeUp: true})
	if err != nil {
		t.Fatalf("a /24 is within the cap: %v", err)
	}
	sc, err := a.St.GetScan(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	var _ store.Scan = sc
	if !strings.Contains(string(sc.Options), `"assume_up":true`) {
		t.Fatalf("assume_up must be stored so --resume reproduces the run: %s", sc.Options)
	}
}
