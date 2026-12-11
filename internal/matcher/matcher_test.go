package matcher

import (
	"context"
	"strings"
	"testing"

	"babylon/internal/store"
)

func TestCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"2.4.49", "2.4.51", -1},
		{"2.4.51", "2.4.51", 0},
		{"2.10.0", "2.9.9", 1}, // numeric, not lexical
		{"1.0", "1.0.0", -1},   // longer numeric tail is newer
		{"1.0rc1", "1.0", -1},  // pre-release below release
		{"1.0beta2", "1.0rc1", -1},
		{"8.4p1", "8.4", 1},    // portable patch above base
		{"8.4p1", "8.5", -1},   // but below the next release
		{"8.4-p1", "8.4p1", 0}, // NVD "version:update" form
		{"1.0.2k", "1.0.2m", -1},
		{"1.0.2a", "1.0.2", 1}, // trailing letter is a patch level, not an alpha
		{"1.0a1", "1.0", -1},   // letter+number is a pre-release
		{"v3.0.2", "3.0.2", 0},
		{"007", "7", 0},
		{"1.2.3.4.5", "1.2.3.4", 1},
		{"5.0.14", "6.0.0", -1},
	}
	for _, c := range cases {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
		if got := Compare(c.b, c.a); got != -c.want {
			t.Errorf("Compare(%q,%q)=%d want %d (antisymmetry)", c.b, c.a, got, -c.want)
		}
	}
}

func TestCleanVersion(t *testing.T) {
	for in, want := range map[string]string{
		"8.9p1 Ubuntu 3ubuntu0.1": "8.9p1",
		"2.4.49 ((Unix))":         "2.4.49",
		"":                        "",
		"unknown":                 "",
		"Redis 5.0.14":            "5.0.14",
	} {
		if got := CleanVersion(in); got != want {
			t.Errorf("CleanVersion(%q)=%q want %q", in, got, want)
		}
	}
}

func fl(f float64) *float64 { return &f }

func seed(t *testing.T) *store.Store {
	t.Helper()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(db)
	t.Cleanup(func() { st.Close() })
	recs := []store.CVERecord{
		{ID: "CVE-2021-41773", Description: "path traversal", CVSS: fl(7.5), Status: "Analyzed",
			Matches: []store.CPEMatch{{Vendor: "apache", Product: "http_server", Exact: "2.4.49"}}},
		{ID: "CVE-2021-23017", Description: "nginx resolver", CVSS: fl(7.7), Status: "Analyzed",
			Matches: []store.CPEMatch{{Vendor: "f5", Product: "nginx", StartIncl: "0.6.18", EndExcl: "1.20.1"}}},
		{ID: "CVE-2099-0001", Description: "unrelated vendor shipping a product also named nginx", CVSS: fl(1), Status: "Analyzed",
			Matches: []store.CPEMatch{{Vendor: "othervendor", Product: "nginx", Exact: "1.16.0"}}}, // two vendors => unique-vendor fallback cannot rescue a missing alias
		{ID: "CVE-2022-0543", Description: "redis lua", CVSS: fl(10), Status: "Analyzed",
			Matches: []store.CPEMatch{{Vendor: "redis", Product: "redis", StartIncl: "5.0.0", EndExcl: "5.0.15"}}},
		{ID: "CVE-2011-2523", Description: "vsftpd backdoor", CVSS: fl(9.8), Status: "Analyzed",
			Matches: []store.CPEMatch{{Vendor: "vsftpd_project", Product: "vsftpd", Exact: "2.3.4"}, {Vendor: "vsftpd_project", Product: "vsftpd", StartIncl: "3.0.0", EndIncl: "3.0.2"}}},
		{ID: "CVE-2008-2375", Description: "redhat-packaged vsftpd", CVSS: fl(5), Status: "Analyzed",
			Matches: []store.CPEMatch{{Vendor: "redhat", Product: "vsftpd", Exact: "0.0.1"}}}, // second vendor: fallback cannot hide a missing alias
		{ID: "CVE-2000-0001", Description: "every version of exotic", CVSS: fl(5), Status: "Analyzed",
			Matches: []store.CPEMatch{{Vendor: "exoticvendor", Product: "exotic"}}}, // unbounded
		{ID: "CVE-2000-0002", Description: "exotic old", CVSS: fl(5), Status: "Analyzed",
			Matches: []store.CPEMatch{{Vendor: "exoticvendor", Product: "exotic", EndExcl: "2.0"}}},
		{ID: "CVE-2023-0001", Description: "wp plugin", CVSS: fl(6), Status: "Analyzed",
			Matches: []store.CPEMatch{{Vendor: "apache", Product: "http_server", EndExcl: "9", TargetSW: "wordpress"}}},
	}
	if err := st.UpsertCVEs(context.Background(), recs, nil); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestMatchByCPEAndRange(t *testing.T) {
	st := seed(t)
	// the OS is stated (not Linux): an unknown OS would make a distro-packaged product tentative
	hits, stats, err := Match(context.Background(), st, Service{Port: 80, Product: "Apache httpd", Version: "2.4.49", OS: "Microsoft Windows Server 2019", CPEs: []string{"cpe:/a:apache:http_server:2.4.49"}})
	if err != nil || !stats.Checked {
		t.Fatal(err, stats)
	}
	if len(hits) != 1 || hits[0].CVE != "CVE-2021-41773" {
		t.Fatalf("hits=%+v (target_sw-scoped CVE must be ignored)", hits)
	}
	if hits[0].Confidence != "firm" {
		t.Errorf("upstream apache with no distro hint should be firm, got %s", hits[0].Confidence)
	}
}

func TestVendorAliasNginxAndRedis(t *testing.T) {
	st := seed(t)
	// Nmap says igor_sysoev; NVD says f5. Without the alias this returned zero in the spike.
	hits, _, err := Match(context.Background(), st, Service{Port: 80, CPEs: []string{"cpe:/a:igor_sysoev:nginx:1.16.0"}})
	if err != nil || len(hits) != 1 || hits[0].CVE != "CVE-2021-23017" || hits[0].FixedIn != "1.20.1" {
		t.Fatalf("nginx alias: %+v %v", hits, err)
	}
	hits, _, _ = Match(context.Background(), st, Service{Port: 6379, CPEs: []string{"cpe:/a:redislabs:redis:5.0.14"}})
	if len(hits) != 1 || hits[0].CVE != "CVE-2022-0543" {
		t.Fatalf("redis alias: %+v", hits)
	}
	// Nmap's real spelling (found by the live lab scan) is vsftpd:vsftpd.
	if h, _, _ := Match(context.Background(), st, Service{Port: 21, CPEs: []string{"cpe:/a:vsftpd:vsftpd:3.0.2"}}); len(h) != 1 {
		t.Fatalf("vsftpd:vsftpd alias: %+v", h)
	}
	hits, _, _ = Match(context.Background(), st, Service{Port: 21, CPEs: []string{"cpe:/a:beasts:vsftpd:3.0.2"}})
	if len(hits) != 1 || hits[0].CVE != "CVE-2011-2523" {
		t.Fatalf("vsftpd alias+range: %+v", hits)
	}
}

func TestProductOnlyFallbackAndUnbounded(t *testing.T) {
	st := seed(t)
	hits, stats, err := Match(context.Background(), st, Service{CPEs: []string{"cpe:/a:somebodyelse:exotic:1.5"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].CVE != "CVE-2000-0002" {
		t.Fatalf("hits=%+v", hits)
	}
	if stats.Unbounded != 1 {
		t.Errorf("the 'every version' range must be counted and skipped, got %d", stats.Unbounded)
	}
	if stats.AliasUsed == "" {
		t.Error("fallback must be reported")
	}
}

func TestProductNameWithoutCPE(t *testing.T) {
	st := seed(t)
	hits, _, _ := Match(context.Background(), st, Service{Product: "Redis key-value store", Version: "5.0.14"})
	if len(hits) != 1 {
		t.Fatalf("hits=%+v", hits)
	}
	if _, stats, _ := Match(context.Background(), st, Service{Product: "Redis key-value store"}); stats.Checked {
		t.Error("no version: must not claim the service was checked")
	}
}

func TestBackportConfidence(t *testing.T) {
	st := seed(t)
	base := Service{Port: 80, Product: "Apache httpd", Version: "2.4.49", CPEs: []string{"cpe:/a:apache:http_server:2.4.49"}}
	cases := []struct {
		name       string
		mod        func(*Service)
		want       string
		wantCaveat bool
	}{
		{"plain upstream, known non-Linux OS", func(s *Service) { s.OS = "Microsoft Windows Server 2019" }, "firm", false},
		{"no OS fingerprint (unprivileged scan)", func(*Service) {}, "tentative", true},
		{"ubuntu in version", func(s *Service) { s.Version = "2.4.49 (Ubuntu)" }, "tentative", true},
		{"debian in extrainfo", func(s *Service) { s.Extra = "Debian" }, "tentative", true},
		{"el8 build", func(s *Service) { s.Version = "2.4.49-1.el8" }, "tentative", true},
		{"alpine banner", func(s *Service) { s.Banner = "Server: Apache (Alpine)" }, "tentative", true},
		{"linux host, packaged product", func(s *Service) { s.OS = "Linux 5.15" }, "tentative", true},
		{"windows host", func(s *Service) { s.OS = "Microsoft Windows Server 2019" }, "firm", false},
	}
	for _, c := range cases {
		s := base
		c.mod(&s)
		hits, _, err := Match(context.Background(), st, s)
		if err != nil || len(hits) != 1 {
			t.Fatalf("%s: %v %+v", c.name, err, hits)
		}
		if hits[0].Confidence != c.want {
			t.Errorf("%s: confidence=%s want %s", c.name, hits[0].Confidence, c.want)
		}
		if (hits[0].Caveat != "") != c.wantCaveat {
			t.Errorf("%s: caveat=%q", c.name, hits[0].Caveat)
		}
		if hits[0].Confidence == "confirmed" {
			t.Errorf("%s: unauthenticated version matching must never yield confirmed", c.name)
		}
	}
}

func TestVsftpdIsNotBackportProne(t *testing.T) {
	// Spec: vsftpd/Tomcat style upstream software falls cleanly in range => firm,
	// even on a Linux host.
	if c, _ := Assess("vsftpd", "vsftpd 3.0.2", "Linux 5.4"); c != "firm" {
		t.Errorf("vsftpd on Linux = %s, want firm", c)
	}
	if c, _ := Assess("tomcat", "Apache Tomcat 9.0.1", "Linux 5.4"); c != "firm" {
		t.Errorf("tomcat on Linux = %s, want firm", c)
	}
}

func TestUnknownOSIsNotEvidenceOfAnUnpatchedBuild(t *testing.T) {
	// An unprivileged scan has no OS guess. OpenSSH, nginx and friends are almost always a distribution's build
	// there, so an in-range version is only tentative; software distributions do not package this way stays firm.
	for _, os := range []string{"", "  "} {
		if c, cav := Assess("openssh", "OpenSSH 8.0", os); c != "tentative" || cav == "" {
			t.Errorf("openssh with OS %q = %s %q, want tentative with the backport caveat", os, c, cav)
		}
		if c, _ := Assess("redis", "Redis 5.0.14", os); c != "firm" {
			t.Errorf("redis with OS %q = %s, want firm", os, c)
		}
	}
	// a known non-Linux OS means the build is not a Linux distribution's
	if c, _ := Assess("openssh", "OpenSSH 8.0", "Microsoft Windows 10"); c != "firm" {
		t.Errorf("openssh on Windows = %s, want firm", c)
	}
}

func TestRangeBoundaries(t *testing.T) {
	m := store.CPEMatch{StartIncl: "1.0", EndExcl: "2.0"}
	for v, want := range map[string]bool{"0.9": false, "1.0": true, "1.9.9": true, "2.0": false, "2.0rc1": true} {
		if _, got := inRange(v, m); got != want {
			t.Errorf("[1.0,2.0) contains %s = %v want %v", v, got, want)
		}
	}
	m = store.CPEMatch{StartExcl: "1.0", EndIncl: "2.0"}
	for v, want := range map[string]bool{"1.0": false, "1.0.1": true, "2.0": true, "2.0.1": false} {
		if _, got := inRange(v, m); got != want {
			t.Errorf("(1.0,2.0] contains %s = %v want %v", v, got, want)
		}
	}
}

func TestImpreciseVersionsAreNotMatched(t *testing.T) {
	for _, v := range []string{"9.6.20 - 9.6.23 or 11.14 - 11.18", "2.2.X - 2.3.X", "2.2.X", "4", "1.x", "3.*"} {
		if ImpreciseVersion(v) == "" {
			t.Errorf("%q must be rejected", v)
		}
	}
	for _, v := range []string{"", "2.4.49", "8.4p1 Debian 5", "1.16.0", "5.0.14", "10.5.29", "4.4.30", "7.4"} {
		if why := ImpreciseVersion(v); why != "" {
			t.Errorf("%q wrongly rejected: %s", v, why)
		}
	}
	if _, st, _ := Match(context.Background(), nil, Service{Product: "Samba smbd", Version: "4", CPEs: []string{"cpe:/a:samba:samba"}}); st.Checked || st.Reason == "" {
		t.Errorf("bare major must be a visible skip: %+v", st)
	}
}

func TestMariaDBHandshakePrefixDoesNotMatchMariaDB55(t *testing.T) {
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(db)
	t.Cleanup(func() { st.Close() })
	err = st.UpsertCVEs(context.Background(), []store.CVERecord{
		{ID: "CVE-2015-0001", Description: "old mariadb 5.5 issue", CVSS: fl(7), Status: "Analyzed",
			Matches: []store.CPEMatch{{Vendor: "mariadb", Product: "mariadb", StartIncl: "5.5.0", EndExcl: "5.5.41"}}},
		{ID: "CVE-2023-0002", Description: "mariadb 10.5 issue", CVSS: fl(7), Status: "Analyzed",
			Matches: []store.CPEMatch{{Vendor: "mariadb", Product: "mariadb", StartIncl: "10.5.0", EndExcl: "10.5.30"}}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The MySQL handshake of MariaDB 10.5.29 announces "5.5.5-10.5.29".
	hits, _, err := Match(context.Background(), st, Service{Port: 3306, Product: "MariaDB", Version: "5.5.5-10.5.29", CPEs: []string{"cpe:/a:mariadb:mariadb:5.5.5-10.5.29"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].CVE != "CVE-2023-0002" {
		t.Fatalf("hits = %+v, want only the 10.5 CVE", hits)
	}
	for in, want := range map[string]string{"5.5.5-10.5.29": "10.5.29", "5.5.5-10.3.39-MariaDB": "10.3.39-MariaDB", "5.5.5": "5.5.5", "5.5.5-beta": "5.5.5-beta", "8.0.36": "8.0.36"} {
		if got := UnwrapMariaDB(in); got != want {
			t.Errorf("UnwrapMariaDB(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestVendorCNARangeAddsATentativeHitWhereNVDDisagrees(t *testing.T) {
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(db)
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	// NVD's configuration starts at 2.4.60; the vendor's own record says 2.4.0 through 2.4.68 (CVE-2026-47360).
	if err := st.UpsertCVEs(ctx, []store.CVERecord{
		{ID: "CVE-2026-47360", Description: "mod_session_cookie leak", CVSS: fl(5.3), Status: "Analyzed",
			Matches: []store.CPEMatch{{Vendor: "apache", Product: "http_server", StartIncl: "2.4.60", EndExcl: "2.4.69"}}},
		{ID: "CVE-2026-50000", Description: "agrees with NVD", CVSS: fl(5), Status: "Analyzed",
			Matches: []store.CPEMatch{{Vendor: "apache", Product: "http_server", StartIncl: "2.4.0", EndExcl: "2.4.60"}}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddCVEListRanges(ctx, []store.CVERecord{
		{ID: "CVE-2026-47360", CNAMatches: []store.CPEMatch{{Vendor: "apache", Product: "http_server", StartIncl: "2.4.0", EndIncl: "2.4.68"}}},
		{ID: "CVE-2026-50000", CNAMatches: []store.CPEMatch{{Vendor: "apache", Product: "http_server", StartIncl: "2.4.0", EndExcl: "2.4.60"}}},
	}); err != nil {
		t.Fatal(err)
	}
	svc := Service{Port: 80, Product: "Apache httpd", Version: "2.4.49", OS: "Microsoft Windows Server 2019", CPEs: []string{"cpe:/a:apache:http_server:2.4.49"}}
	hits, _, err := Match(ctx, st, svc)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Hit{}
	for _, h := range hits {
		by[h.CVE] = h
	}
	d := by["CVE-2026-47360"]
	if d.CVE == "" || d.Basis != "vendor-cna" || d.Confidence != "tentative" || !strings.Contains(d.Caveat, "disagree") || d.Range != ">= 2.4.0, <= 2.4.68" {
		t.Fatalf("vendor-only hit: %+v", d)
	}
	a := by["CVE-2026-50000"]
	if a.CVE == "" || a.Basis != "" || a.Confidence == "tentative" {
		t.Fatalf("a CVE both sources agree on must stay an ordinary NVD hit: %+v", a)
	}
	if len(hits) != 2 {
		t.Fatalf("each CVE once: %+v", hits)
	}
	// a version outside the vendor's range is not reported
	hits, _, _ = Match(ctx, st, Service{Port: 80, Version: "2.4.70", CPEs: []string{"cpe:/a:apache:http_server:2.4.70"}})
	if len(hits) != 0 {
		t.Fatalf("2.4.70: %+v", hits)
	}
	// the NVD import never deletes the vendor ranges, and re-importing replaces rather than duplicates them
	st.AddCVEListRanges(ctx, []store.CVERecord{{ID: "CVE-2026-47360", CNAMatches: []store.CPEMatch{{Vendor: "apache", Product: "http_server", StartIncl: "2.4.0", EndIncl: "2.4.68"}}}})
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM cpe_match WHERE cve_id='CVE-2026-47360' AND source='cna'`).Scan(&n)
	if n != 1 {
		t.Fatalf("cna rows = %d", n)
	}
	st.UpsertCVEs(ctx, []store.CVERecord{{ID: "CVE-2026-47360", Description: "x", Status: "Analyzed", Matches: []store.CPEMatch{{Vendor: "apache", Product: "http_server", StartIncl: "2.4.60", EndExcl: "2.4.69"}}}}, nil)
	db.QueryRow(`SELECT COUNT(*) FROM cpe_match WHERE cve_id='CVE-2026-47360' AND source='cna'`).Scan(&n)
	if n != 1 {
		t.Fatalf("an NVD update removed the vendor range: %d", n)
	}
}

// NVD bounds some products (ffmpeg) by a git snapshot date; a release number is not "before" a date.
func TestDateBoundsDoNotMatchReleaseNumbers(t *testing.T) {
	m := store.CPEMatch{EndExcl: "2025-01-13"}
	if _, in := inRange("9.0.2", m); in {
		t.Error("9.0.2 must not be inside '< 2025-01-13'")
	}
	if _, in := inRange("2024-12-01", m); !in {
		t.Error("a date version before the bound is inside it")
	}
	if _, in := inRange("20241201", store.CPEMatch{EndExcl: "20250113"}); !in {
		t.Error("8-digit dates compare with each other")
	}
	if _, in := inRange("1.2.3", store.CPEMatch{EndExcl: "1.2.4"}); !in {
		t.Error("an ordinary range is unaffected")
	}
}

// NVD wrote "< 7.0.35" with no lower bound; the CNA's own range is 7.0.0 to < 7.0.35. MongoDB 4.4.30 is not affected.
func TestOpenStartNVDRangeTakesTheCNAsLowerBound(t *testing.T) {
	rows := []store.MatchRow{
		{CVE: "CVE-2026-9753", Source: "nvd", Match: store.CPEMatch{Vendor: "mongodb", Product: "mongodb", EndExcl: "7.0.35"}},
		{CVE: "CVE-2026-9753", Source: "nvd", Match: store.CPEMatch{Vendor: "mongodb", Product: "mongodb", StartIncl: "8.0.0", EndExcl: "8.0.24"}},
		{CVE: "CVE-2026-9753", Source: "cna", Match: store.CPEMatch{Vendor: "mongodb", Product: "mongodb", StartIncl: "7.0.0", EndExcl: "7.0.35"}},
		{CVE: "CVE-2026-1", Source: "nvd", Match: store.CPEMatch{Vendor: "x", Product: "y", EndExcl: "2.0"}}, // no CNA range: left alone
	}
	got := tightenOpenStarts(rows)
	if _, in := inRange("4.4.30", got[0].Match); in {
		t.Error("4.4.30 must not be inside the tightened 7.0.0 to 7.0.35 range")
	}
	if _, in := inRange("7.0.20", got[0].Match); !in {
		t.Error("7.0.20 is inside the range")
	}
	if got[3].Match.StartIncl != "" {
		t.Error("a row with no CNA counterpart must not be changed")
	}
	if rows[0].Match.StartIncl != "" {
		t.Error("the input rows must not be modified")
	}
}

// The real case: NVD 2.4.0 to < 2.4.69, Apache's own advisory "Affects: 2.4.68" (CVE-2026-56449). Older versions stay
// reported but tentative; 2.4.68 itself, and CVEs without vendor ranges, are unchanged.
func TestVendorCNARangeNarrowerThanNVDMakesTheHitTentative(t *testing.T) {
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(db)
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	if err := st.UpsertCVEs(ctx, []store.CVERecord{
		{ID: "CVE-2026-56449", Description: "mod_proxy_html out-of-bounds write", CVSS: fl(5.3), Status: "Analyzed",
			Matches: []store.CPEMatch{{Vendor: "apache", Product: "http_server", StartIncl: "2.4.0", EndExcl: "2.4.69"}}},
		{ID: "CVE-2026-50001", Description: "no vendor ranges", CVSS: fl(5), Status: "Analyzed",
			Matches: []store.CPEMatch{{Vendor: "apache", Product: "http_server", StartIncl: "2.4.0", EndExcl: "2.4.69"}}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddCVEListRanges(ctx, []store.CVERecord{
		{ID: "CVE-2026-56449", CNAMatches: []store.CPEMatch{{Vendor: "apache", Product: "http_server", Exact: "2.4.68"}}},
	}); err != nil {
		t.Fatal(err)
	}
	match := func(v string) map[string]Hit {
		hits, _, err := Match(ctx, st, Service{Port: 80, Product: "Apache httpd", Version: v, OS: "Microsoft Windows Server 2019", CPEs: []string{"cpe:/a:apache:http_server:" + v}})
		if err != nil {
			t.Fatal(err)
		}
		by := map[string]Hit{}
		for _, h := range hits {
			by[h.CVE] = h
		}
		return by
	}
	old := match("2.4.49")
	if h := old["CVE-2026-56449"]; h.CVE == "" || h.Confidence != "tentative" || h.Basis != "vendor-cna-excludes" || !strings.Contains(h.Caveat, "vendor's own advisory range does not") {
		t.Fatalf("2.4.49: %+v", h)
	}
	if h := old["CVE-2026-50001"]; h.Confidence == "tentative" || h.Basis != "" {
		t.Fatalf("a CVE without vendor ranges must stay as NVD says: %+v", h)
	}
	if h := match("2.4.68")["CVE-2026-56449"]; h.Confidence == "tentative" || h.Basis != "" {
		t.Fatalf("2.4.68 is inside both ranges: %+v", h)
	}
}

// CVE-2020-8022: a SUSE packaging bug NVD bounds by SUSE package versions. Upstream Tomcat 8.5.50 falls inside
// "< 9.0.35-3.39.1" but is not what the CVE is about: tentative, with a caveat.
func TestDistributionPackageBoundMakesTheHitTentative(t *testing.T) {
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(db)
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	if err := st.UpsertCVEs(ctx, []store.CVERecord{
		{ID: "CVE-2020-8022", Description: "Incorrect Default Permissions in the packaging of tomcat on SUSE Linux Enterprise Server 15", CVSS: fl(7.8), Status: "Analyzed",
			Matches: []store.CPEMatch{{Vendor: "apache", Product: "tomcat", EndExcl: "9.0.35-3.39.1"}}},
		{ID: "CVE-2020-1938", Description: "Ghostcat: AJP file read", CVSS: fl(9.8), Status: "Analyzed",
			Matches: []store.CPEMatch{{Vendor: "apache", Product: "tomcat", StartIncl: "8.5.0", EndExcl: "8.5.51"}}},
		// A vendor whose own scheme has a dash, no distribution named: untouched.
		{ID: "CVE-2020-0001", Description: "Tomcat issue before 8.5.60-1", CVSS: fl(5), Status: "Analyzed",
			Matches: []store.CPEMatch{{Vendor: "apache", Product: "tomcat", EndExcl: "8.5.60-1"}}},
		// Both a distribution row and an upstream row include the version: the upstream one wins.
		{ID: "CVE-2020-0002", Description: "Tomcat issue, also fixed in the Debian package 8.5.54-1", CVSS: fl(5), Status: "Analyzed",
			Matches: []store.CPEMatch{{Vendor: "apache", Product: "tomcat", EndExcl: "8.5.54-1"}, {Vendor: "apache", Product: "tomcat", StartIncl: "8.5.0", EndExcl: "8.5.54"}}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	svc := Service{Port: 8080, Product: "tomcat", Version: "8.5.50", OS: "Microsoft Windows Server 2019", CPEs: []string{"cpe:2.3:a:apache:tomcat:8.5.50:*:*:*:*:*:*:*"}}
	hits, _, err := Match(ctx, st, svc)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Hit{}
	for _, h := range hits {
		by[h.CVE] = h
	}
	if d := by["CVE-2020-8022"]; d.Basis != "distro-package" || d.Confidence != "tentative" || !strings.Contains(d.Caveat, "9.0.35-3.39.1") {
		t.Fatalf("SUSE package bound: %+v", d)
	}
	for _, id := range []string{"CVE-2020-1938", "CVE-2020-0001", "CVE-2020-0002"} {
		if h := by[id]; h.CVE == "" || h.Basis != "" || h.Confidence == "tentative" {
			t.Errorf("%s must stay an ordinary hit: %+v", id, h)
		}
	}
	for v, want := range map[string]string{"8.5.50": "9.0.35-3.39.1", "8.5.50-1": "", "2022-04-29": ""} {
		if got := distroBound(v, store.CPEMatch{EndExcl: "9.0.35-3.39.1"}, "on SUSE"); got != want {
			t.Errorf("%s: %q", v, got)
		}
	}
	if distroBound("1.0", store.CPEMatch{EndExcl: "2022-04-29"}, "Debian") != "" {
		t.Error("a date bound is not a package version")
	}
}
