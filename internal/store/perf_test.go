package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func openPerfStore(t testing.TB) *Store {
	t.Helper()
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	st := New(db)
	t.Cleanup(func() { st.Close() })
	return st
}

// explain returns the query plan text for q.
func explain(t *testing.T, st *Store, q string, args ...any) string {
	t.Helper()
	rows, err := st.DB.Query("EXPLAIN QUERY PLAN "+q, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		out = append(out, detail)
	}
	return strings.Join(out, "\n")
}

// A full-table SCAN of a feed table is what made a credentialed scan spend seconds in one query. These tests pin the
// plans of the hot read paths (the tables hold millions of rows on a real database, so a scan is never acceptable).
func TestHotQueriesUseIndexes(t *testing.T) {
	st := openPerfStore(t)

	osv := explain(t, st, `SELECT a.advisory_id FROM osv_affected a WHERE `+ecosystemMatch("a.ecosystem")+` AND a.package IN (?,?)`,
		append(ecosystemArgs("Ubuntu:22.04:LTS"), "openssl", "bash")...)
	if !strings.Contains(osv, "idx_osv_pkg") || strings.Contains(osv, "SCAN a") {
		t.Errorf("OSV package lookup must use idx_osv_pkg, plan:\n%s", osv)
	}

	vendors := explain(t, st, `SELECT DISTINCT vendor FROM cpe_match WHERE product=? LIMIT 5`, "http_server")
	if !strings.Contains(vendors, "idx_cpe_product") || strings.Contains(vendors, "SCAN") {
		t.Errorf("product-only vendor lookup must use idx_cpe_product, plan:\n%s", vendors)
	}

	cands := explain(t, st, `SELECT m.cve_id FROM cpe_match m JOIN cve c ON c.cve_id=m.cve_id WHERE m.vendor=? AND m.product=? AND m.vulnerable=1`, "apache", "http_server")
	if strings.Contains(cands, "SCAN m") {
		t.Errorf("CPE candidate lookup must not scan cpe_match, plan:\n%s", cands)
	}
}

func TestEcosystemMatchIsAPrefixOnColonBoundaries(t *testing.T) {
	st := openPerfStore(t)
	ctx := context.Background()
	recs := func(eco string) []OSVRecord {
		return []OSVRecord{{ID: "ADV-" + eco, Aliases: []string{"CVE-2024-0001"},
			Affected: []OSVAffected{{Ecosystem: eco, Package: "pkg", Introduced: "0", Fixed: "1"}}}}
	}
	all := []OSVRecord{}
	for _, e := range []string{"Debian:12", "Debian:121", "Debian:11", "Ubuntu:22.04:LTS", "Ubuntu:22.04:LTS:Extra", "Ubuntu:22.04"} {
		all = append(all, recs(e)...)
	}
	if err := st.ReplaceOSVEcosystem(ctx, "Debian", all[:3], FeedInfo{Name: "osv:Debian"}); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceOSVEcosystem(ctx, "Ubuntu", all[3:], FeedInfo{Name: "osv:Ubuntu"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		prefix string
		want   int
	}{
		{"Debian:12", 1},        // not Debian:121, not Debian:11
		{"Ubuntu:22.04:LTS", 2}, // itself and its ":"-variant
		{"Ubuntu:22.04", 3},     // Ubuntu:22.04 plus Ubuntu:22.04:LTS and :LTS:Extra
		{"Ubuntu:22", 0},        // a partial segment never matches
		{"Alpine:3.17", 0},
	} {
		got, err := st.OSVForPackages(ctx, c.prefix, []string{"pkg"})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != c.want {
			t.Errorf("%s: %d advisories, want %d (%v)", c.prefix, len(got), c.want, got)
		}
	}
}

// BenchmarkOSVForPackages measures the credentialed-scan lookup on a synthetic table (200 packages, 5 ecosystems).
func BenchmarkOSVForPackages(b *testing.B) {
	st := openPerfStore(b)
	ctx := context.Background()
	var recs []OSVRecord
	for e := 0; e < 5; e++ {
		eco := fmt.Sprintf("Ubuntu:%d.04:LTS", 16+2*e)
		for i := 0; i < 4000; i++ {
			recs = append(recs, OSVRecord{ID: fmt.Sprintf("USN-%d-%d", e, i), Aliases: []string{fmt.Sprintf("CVE-2024-%d", i)},
				Affected: []OSVAffected{{Ecosystem: eco, Package: fmt.Sprintf("pkg%d", i%800), Introduced: "0", Fixed: "1.2"}}})
		}
	}
	if err := st.ReplaceOSVEcosystem(ctx, "Ubuntu", recs, FeedInfo{Name: "osv:Ubuntu"}); err != nil {
		b.Fatal(err)
	}
	names := make([]string, 200)
	for i := range names {
		names[i] = fmt.Sprintf("pkg%d", i*4)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := st.OSVForPackages(ctx, "Ubuntu:22.04:LTS", names); err != nil {
			b.Fatal(err)
		}
	}
}
