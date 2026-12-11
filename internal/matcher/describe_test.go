package matcher

import (
	"context"
	"strings"
	"testing"

	"babylon/internal/store"
)

// CVE-2012-2122 as NVD has it: the description bounds each branch, NVD's configuration lists versions one by one and
// stops short (Oracle MySQL 5.5 at 5.5.21, 5.1 at 5.1.61). The Vulhub baseline runs MySQL 5.5.23 (#152).
const desc20122122 = "sql/password.c in Oracle MySQL 5.1.x before 5.1.63, 5.5.x before 5.5.24, and 5.6.x before 5.6.6, and MariaDB 5.1.x before 5.1.62, 5.2.x before 5.2.12, 5.3.x before 5.3.6, and 5.5.x before 5.5.23, when running in certain environments with certain implementations of the memcmp function, allows remote attackers to bypass authentication by repeatedly authenticating with the same incorrect password, which eventually causes a token comparison to succeed due to an improperly-checked return value."

func seedDescriptionGap(t *testing.T) *store.Store {
	t.Helper()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(db)
	t.Cleanup(func() { st.Close() })
	exact := func(vendor, product, list string) []store.CPEMatch {
		var out []store.CPEMatch
		for _, v := range strings.Fields(list) {
			out = append(out, store.CPEMatch{Vendor: vendor, Product: product, Exact: v})
		}
		return out
	}
	m := exact("oracle", "mysql", "5.1.51 5.1.52 5.1.53 5.1.54 5.1.55 5.1.56 5.1.57 5.1.58 5.1.59 5.1.60 5.1.61 5.5.10 5.5.11 5.5.12 5.5.13 5.5.14 5.5.15 5.5.16 5.5.17 5.5.18 5.5.19 5.5.20 5.5.21 5.6.2 5.6.3 5.6.4 5.6.5")
	m = append(m, exact("mariadb", "mariadb", "5.1.41 5.1.61 5.2.0 5.2.11 5.3.0 5.3.5 5.5.20 5.5.21 5.5.22")...)
	recs := []store.CVERecord{
		{ID: "CVE-2012-2122", Description: desc20122122, CVSS: fl(5.1), Status: "Analyzed", Matches: m},
		// a range in NVD is NVD's statement: never second-guessed from the text
		{ID: "CVE-2099-1000", Description: "Oracle MySQL 5.5.x before 5.5.40 allows something.", CVSS: fl(5), Status: "Analyzed",
			Matches: []store.CPEMatch{{Vendor: "oracle", Product: "mysql", StartIncl: "5.5.0", EndExcl: "5.5.20"}}},
		// NVD lists only the 5.1 branch; the text also names 5.5, which NVD did not call affected at all
		{ID: "CVE-2099-1001", Description: "Oracle MySQL 5.1.x before 5.1.70 and 5.5.x before 5.5.30 allow something.", CVSS: fl(5), Status: "Analyzed",
			Matches: exact("oracle", "mysql", "5.1.60 5.1.61")},
	}
	if err := st.UpsertCVEs(context.Background(), recs, nil); err != nil {
		t.Fatal(err)
	}
	return st
}

func hitFor(t *testing.T, st *store.Store, cpe, cve string) *Hit {
	t.Helper()
	hits, _, err := Match(context.Background(), st, Service{Port: 3306, OS: "Linux", CPEs: []string{cpe}})
	if err != nil {
		t.Fatal(err)
	}
	for i := range hits {
		if hits[i].CVE == cve {
			return &hits[i]
		}
	}
	return nil
}

func TestDescriptionFillsTheTopOfAnExactListThatStopsShort(t *testing.T) {
	st := seedDescriptionGap(t)
	for _, v := range []string{"5.5.23", "5.5.22", "5.1.62"} {
		h := hitFor(t, st, "cpe:/a:mysql:mysql:"+v, "CVE-2012-2122")
		if h == nil {
			t.Fatalf("MySQL %s: the description says it is affected and NVD's list stops short; not reported", v)
		}
		if h.Basis != basisDescription || h.Confidence != "tentative" || !strings.Contains(h.Range, "CVE description") || !strings.Contains(h.Caveat, "one by one") {
			t.Errorf("MySQL %s: must be tentative and say the range is from the description: %+v", v, h)
		}
	}
	if h := hitFor(t, st, "cpe:/a:mysql:mysql:5.5.23", "CVE-2012-2122"); h.FixedIn != "5.5.24" {
		t.Errorf("fixed in = %q, want 5.5.24 (the MySQL clause, not MariaDB's 5.5.23)", h.FixedIn)
	}
}

func TestDescriptionGapLeavesEveryOtherCaseToNVD(t *testing.T) {
	st := seedDescriptionGap(t)
	// a listed version is an ordinary match
	if h := hitFor(t, st, "cpe:/a:mysql:mysql:5.5.21", "CVE-2012-2122"); h == nil || h.Basis != "" {
		t.Errorf("listed 5.5.21 must be an ordinary NVD match: %+v", h)
	}
	for _, c := range []struct{ cpe, cve, why string }{
		{"cpe:/a:mysql:mysql:5.5.24", "CVE-2012-2122", "the fixed version"},
		{"cpe:/a:mysql:mysql:5.5.5", "CVE-2012-2122", "below NVD's list: the gap is only filled at the top"},
		{"cpe:/a:mariadb:mariadb:5.5.23", "CVE-2012-2122", "MariaDB's own clause says before 5.5.23; MySQL's 5.5.24 must not leak across"},
		{"cpe:/a:mysql:mysql:5.5.25", "CVE-2099-1000", "NVD gives a range: never second-guessed"},
		{"cpe:/a:mysql:mysql:5.5.25", "CVE-2099-1001", "NVD lists no 5.5 version at all"},
	} {
		if h := hitFor(t, st, c.cpe, c.cve); h != nil {
			t.Errorf("%s %s reported (%s): %+v", c.cpe, c.cve, c.why, h)
		}
	}
}

func TestProductSegmentsStopAtTheNextProduct(t *testing.T) {
	segs := productSegments(desc20122122, "mysql")
	if len(segs) != 1 || strings.Contains(segs[0], "MariaDB") || !strings.Contains(segs[0], "5.6.x before 5.6.6") {
		t.Fatalf("mysql segments: %q", segs)
	}
	segs = productSegments(desc20122122, "mariadb")
	if len(segs) != 1 || strings.Contains(segs[0], "5.5.24") || !strings.Contains(segs[0], "5.5.x before 5.5.23") {
		t.Fatalf("mariadb segments: %q", segs)
	}
	if productSegments("A flaw in the parser allows a crash.", "mysql") != nil {
		t.Error("a description that never names the product has no segment")
	}
}
