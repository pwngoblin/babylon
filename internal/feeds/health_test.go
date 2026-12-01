package feeds

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"babylon/internal/store"
)

func healthStore(t *testing.T) *store.Store {
	t.Helper()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return store.New(db)
}

func joined(hs []Health) string {
	var b strings.Builder
	for _, h := range hs {
		b.WriteString(h.Level + ": " + h.Message + "\n")
	}
	return b.String()
}

func TestHealthWarnsOnMissingAndStaleFeeds(t *testing.T) {
	st := healthStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	hs, err := CheckHealth(ctx, st, now)
	if err != nil {
		t.Fatal(err)
	}
	out := joined(hs)
	if !strings.Contains(out, "warn: kev: never downloaded") || !strings.Contains(out, "warn: nvd: never downloaded") {
		t.Errorf("missing feeds not reported:\n%s", out)
	}
	// kev fetched 6 days ago: past the 3 day limit. nvd fresh.
	st.SetFeed(ctx, store.FeedInfo{Name: "kev", Version: "x", FetchedAt: now.Add(-6 * 24 * time.Hour).Format(time.RFC3339), Count: 10})
	st.SetFeed(ctx, store.FeedInfo{Name: "nvd", Version: "y", FetchedAt: now.Add(-time.Hour).Format(time.RFC3339), Count: 10})
	hs, _ = CheckHealth(ctx, st, now)
	out = joined(hs)
	if !strings.Contains(out, "warn: kev: updated 6d ago, past its freshness limit of 3d ago") {
		t.Errorf("stale kev not reported:\n%s", out)
	}
	if strings.Contains(out, "nvd: never") || strings.Contains(out, "warn: nvd:") {
		t.Errorf("fresh nvd flagged:\n%s", out)
	}
}

func TestHealthFlagsLowRangeShareOfRecentCVEs(t *testing.T) {
	st := healthStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	fresh := now.Add(-time.Hour).Format(time.RFC3339)
	st.SetFeed(ctx, store.FeedInfo{Name: "kev", FetchedAt: fresh, Count: 1})
	st.SetFeed(ctx, store.FeedInfo{Name: "nvd", FetchedAt: fresh, Count: 10})
	var recs []store.CVERecord
	for i := 0; i < 10; i++ { // 4 of 10 recent CVEs have a range
		r := store.CVERecord{ID: fmt.Sprintf("CVE-2026-%04d", i), Published: "2026-06-01T00:00:00.000"}
		if i < 4 {
			r.Matches = []store.CPEMatch{{Vendor: "v", Product: "p", EndExcl: "2"}}
		}
		recs = append(recs, r)
	}
	// old CVEs without ranges must not count against the recent share, nor rejected ones
	recs = append(recs, store.CVERecord{ID: "CVE-2019-0001", Published: "2019-01-01T00:00:00.000"},
		store.CVERecord{ID: "CVE-2026-9999", Published: "2026-06-01T00:00:00.000", Status: "Rejected"})
	if err := st.UpsertCVEs(ctx, recs, nil); err != nil {
		t.Fatal(err)
	}
	hs, _ := CheckHealth(ctx, st, now)
	out := joined(hs)
	if !strings.Contains(out, "warn: 40% of the 10 CVEs") {
		t.Errorf("low share not flagged:\n%s", out)
	}
}

func TestTemplatePinMismatchIsRefused(t *testing.T) {
	d := strings.Repeat("ab", 32)
	if err := checkPin("abababab", d); err != nil {
		t.Errorf("matching prefix refused: %v", err)
	}
	if err := checkPin("deadbeef", d); err == nil {
		t.Error("mismatching pin accepted")
	}
	if err := checkPin("abab", d); err == nil {
		t.Error("too-short pin accepted")
	}
}

func TestTemplateDigestChangesWithContentAndIgnoresLocation(t *testing.T) {
	a := TemplateDigest("/nonexistent", []store.NucleiTemplate{{Path: "a.yaml", ID: "a", Severity: "high"}, {Path: "b.yaml", ID: "b", Severity: "low"}})
	b := TemplateDigest("/nonexistent", []store.NucleiTemplate{{Path: "b.yaml", ID: "b", Severity: "low"}, {Path: "a.yaml", ID: "a", Severity: "high"}})
	c := TemplateDigest("/nonexistent", []store.NucleiTemplate{{Path: "a.yaml", ID: "a", Severity: "critical"}, {Path: "b.yaml", ID: "b", Severity: "low"}})
	if a != b || a == c {
		t.Errorf("digest order/content: %s %s %s", a[:8], b[:8], c[:8])
	}
}
