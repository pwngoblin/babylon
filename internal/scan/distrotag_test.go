package scan

import (
	"context"
	"strings"
	"testing"

	"babylon/internal/store"
)

func TestDebUpstream(t *testing.T) {
	for in, want := range map[string]string{
		"2.4.52-1ubuntu4.3": "2.4.52", "1:8.9p1-3ubuntu0.1": "8.9p1", "2.4.59-1~deb12u1": "2.4.59", "1.18.0": "1.18.0", "0": "0",
	} {
		if got := debUpstream(in); got != want {
			t.Errorf("debUpstream(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClassifyRanges(t *testing.T) {
	adv := func(intro, fixed, last string) store.PkgAdvisory {
		return store.PkgAdvisory{Introduced: intro, Fixed: fixed, LastAffected: last}
	}
	for _, c := range []struct {
		name string
		recs []store.PkgAdvisory
		want tagClass
	}{
		{"fixed in a later upstream", []store.PkgAdvisory{adv("0", "2.4.59-1~deb12u1", "")}, tagAffected},
		{"fixed in a revision of the same upstream", []store.PkgAdvisory{adv("0", "2.4.57-2+deb12u1", "")}, tagRevision},
		{"fixed before this upstream", []store.PkgAdvisory{adv("0", "2.4.56-1", "")}, tagNotAffected},
		{"no records", nil, tagNotAffected},
		{"a record without a range", []store.PkgAdvisory{adv("", "", "")}, tagNotAffected},
		{"introduced after this upstream", []store.PkgAdvisory{adv("2.4.60-1", "2.4.62-1", "")}, tagNotAffected},
		{"last affected below", []store.PkgAdvisory{adv("0", "", "2.4.50-1")}, tagNotAffected},
		{"unfixed", []store.PkgAdvisory{adv("0", "", "")}, tagAffected},
		{"fixed in a revision uploaded before the release", []store.PkgAdvisory{adv("0", "2.4.57-1", "")}, tagNotAffected},
		{"fixed in an Ubuntu revision before the release", []store.PkgAdvisory{adv("0", "2.4.57-1ubuntu2", "")}, tagNotAffected},
		{"fixed in an Ubuntu stable update", []store.PkgAdvisory{adv("0", "2.4.57-1ubuntu2.1", "")}, tagRevision},
		{"worst record wins", []store.PkgAdvisory{adv("0", "2.4.56-1", ""), adv("0", "2.4.57-2+deb12u1", "")}, tagRevision},
	} {
		if got, _ := classifyRanges("2.4.57", c.recs); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}

// seedApache mirrors the shape of the real Debian data for apache2: Debian 12 shipped 2.4.57 and its first stable
// fix is 2.4.59; Debian 11 moved from 2.4.56 straight to 2.4.59; Debian 13 fixed 2.4.58 before its release.
func seedApache(t *testing.T, st *store.Store) {
	t.Helper()
	a := func(eco, fixed string) store.OSVAffected {
		return store.OSVAffected{Ecosystem: eco, Package: "apache2", Introduced: "0", Fixed: fixed}
	}
	err := st.ReplaceOSVEcosystem(context.Background(), "Debian", []store.OSVRecord{
		{ID: "DEBIAN-CVE-2023-0001", Summary: "fixed upstream in 2.4.59", Affected: []store.OSVAffected{
			a("Debian:11", "2.4.59-1~deb11u1"), a("Debian:12", "2.4.59-1~deb12u1"), a("Debian:13", "2.4.59-1")}},
		{ID: "DEBIAN-CVE-2023-0002", Summary: "fixed before bookworm", Affected: []store.OSVAffected{
			a("Debian:11", "2.4.56-1~deb11u2"), a("Debian:12", "2.4.56-1"), a("Debian:13", "2.4.56-1")}},
		{ID: "DEBIAN-CVE-2023-0003", Summary: "only Debian 11", Affected: []store.OSVAffected{a("Debian:11", "2.4.62-1~deb11u1")}},
		{ID: "DEBIAN-CVE-2023-0004", Summary: "trixie pre-release", Affected: []store.OSVAffected{a("Debian:13", "2.4.58-1")}},
		{ID: "DEBIAN-CVE-2003-1307", Summary: "never fixed", Affected: []store.OSVAffected{{Ecosystem: "Debian:12", Package: "apache2", Introduced: "0"}}},
	}, store.FeedInfo{Name: "osv:Debian"})
	if err != nil {
		t.Fatal(err)
	}
	err = st.ReplaceOSVEcosystem(context.Background(), "Ubuntu", []store.OSVRecord{
		{ID: "UBUNTU-CVE-2022-0001", Summary: "fixed in a jammy update", Affected: []store.OSVAffected{
			{Ecosystem: "Ubuntu:22.04:LTS", Package: "apache2", Introduced: "0", Fixed: "2.4.52-1ubuntu4.3"},
			{Ecosystem: "Ubuntu:Pro:22.04:LTS", Package: "apache2", Introduced: "0", Fixed: "2.4.52-1ubuntu4.3"}}},
		{ID: "UBUNTU-CVE-2022-0002", Summary: "fixed in a later jammy update", Affected: []store.OSVAffected{
			{Ecosystem: "Ubuntu:22.04:LTS", Package: "apache2", Introduced: "0", Fixed: "2.4.52-1ubuntu4.20"}}},
		{ID: "UBUNTU-CVE-2021-0003", Summary: "fixed before jammy", Affected: []store.OSVAffected{
			{Ecosystem: "Ubuntu:22.04:LTS", Package: "apache2", Introduced: "0", Fixed: "2.4.51-1ubuntu1"}}},
		// noble fixed 2.4.52 before its release and shipped 2.4.58: it must not be a candidate for a 2.4.52 banner
		{ID: "UBUNTU-CVE-2024-0004", Summary: "noble only", Affected: []store.OSVAffected{
			{Ecosystem: "Ubuntu:24.04:LTS", Package: "apache2", Introduced: "0", Fixed: "2.4.52-1ubuntu2"},
			{Ecosystem: "Ubuntu:24.04:LTS", Package: "apache2", Introduced: "0", Fixed: "2.4.58-1ubuntu8.1"}}},
	}, store.FeedInfo{Name: "osv:Ubuntu"})
	if err != nil {
		t.Fatal(err)
	}
}

func TestTagReleasesPicksTheReleaseThatShippedTheVersion(t *testing.T) {
	db, _ := store.Open(":memory:")
	st := store.New(db)
	defer st.Close()
	seedApache(t, st)
	ctx := context.Background()
	for _, c := range []struct{ distro, upstream, want string }{
		{"Debian", "2.4.57", "Debian:12"},        // span: not 11 (skipped 2.4.57), not 13 (fixed 2.4.58 before release)
		{"Ubuntu", "2.4.52", "Ubuntu:22.04:LTS"}, // exact: a stable update of 2.4.52; noble's 2.4.52 upload was pre-release
		{"Debian", "2.4.99", ""},
	} {
		rels, err := tagReleases(ctx, st, c.distro, "apache2", c.upstream, false)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range rels {
			got = append(got, r.eco)
		}
		if strings.Join(got, ",") != c.want {
			t.Errorf("%s %s: releases %v, want %s", c.distro, c.upstream, got, c.want)
		}
	}
}

func TestDistroTagFindings(t *testing.T) {
	db, _ := store.Open(":memory:")
	st := store.New(db)
	defer st.Close()
	seedApache(t, st)
	ctx := context.Background()
	svc := func(product, version, extra string) store.ServiceInfo {
		return store.ServiceInfo{Address: "10.0.0.5", Port: 80, Proto: "tcp", Name: "http", Product: product, Version: version, Extra: extra}
	}

	// Debian 12, 2.4.57: one CVE fixed in 2.4.59 (firm), one fixed before the release and one never fixed (not reported)
	fs, handled, err := distroTagFindings(ctx, st, svc("Apache httpd", "2.4.57", "(Debian)"))
	if err != nil || !handled || len(fs) != 1 {
		t.Fatalf("Debian: handled=%v err=%v findings=%+v", handled, err, fs)
	}
	if f := fs[0]; f.CVEs[0] != "CVE-2023-0001" || f.Confidence != "firm" || !strings.Contains(f.Remediation, "2.4.59-1~deb12u1") ||
		f.Engine != "banner-advisory" || f.Port != 80 {
		t.Errorf("Debian finding: %+v", f)
	}

	// Ubuntu 22.04, 2.4.52: both CVEs depend on the revision, so one tentative finding names the newest fix
	fs, handled, err = distroTagFindings(ctx, st, svc("Apache httpd", "2.4.52", "(Ubuntu)"))
	if err != nil || !handled || len(fs) != 1 {
		t.Fatalf("Ubuntu: handled=%v err=%v findings=%+v", handled, err, fs)
	}
	if f := fs[0]; len(f.CVEs) != 2 || f.Confidence != "tentative" || !strings.Contains(f.Remediation, "2.4.52-1ubuntu4.20 (Ubuntu:22.04:LTS)") {
		t.Errorf("Ubuntu finding: %+v", f)
	}

	// Not handled, so upstream matching still runs: no tag, another product, a version no release shipped, a odd version
	for _, s := range []store.ServiceInfo{
		svc("Apache httpd", "2.4.57", ""), svc("lighttpd", "1.4.59", "(Debian)"), svc("Apache httpd", "2.4.99", "(Debian)"),
		svc("Apache httpd", "2.4.57-dev", "(Debian)"),
	} {
		if _, handled, err := distroTagFindings(ctx, st, s); err != nil || handled {
			t.Errorf("%+v: handled=%v err=%v", s, handled, err)
		}
	}
}

func TestOSVEcosystemsWalksTheIndex(t *testing.T) {
	db, _ := store.Open(":memory:")
	st := store.New(db)
	defer st.Close()
	seedApache(t, st)
	got, err := st.OSVEcosystems(context.Background(), "Ubuntu:")
	if err != nil || strings.Join(got, ",") != "Ubuntu:22.04:LTS,Ubuntu:24.04:LTS,Ubuntu:Pro:22.04:LTS" {
		t.Errorf("got %v, %v", got, err)
	}
}

// An untagged Apache/nginx (Debian's nginx sends no tag) on a host whose SSH banner names the distribution (#72).
func TestInferredTagFindings(t *testing.T) {
	db, _ := store.Open(":memory:")
	st := store.New(db)
	defer st.Close()
	seedApache(t, st)
	ctx := context.Background()
	web := func(addr, version string) store.ServiceInfo {
		return store.ServiceInfo{Address: addr, Port: 80, Proto: "tcp", Name: "http", Product: "Apache httpd", Version: version}
	}
	ssh := func(addr, version string) store.ServiceInfo {
		return store.ServiceInfo{Address: addr, Port: 22, Proto: "tcp", Name: "ssh", Product: "OpenSSH", Version: version, Extra: "protocol 2.0"}
	}

	// Ubuntu host, 2.4.52 shipped exactly by 22.04: answered from the release's data, and the finding says it was inferred.
	all := []store.ServiceInfo{ssh("10.0.0.1", "8.9p1 Ubuntu 3ubuntu0.13"), web("10.0.0.1", "2.4.52")}
	fs, handled, err := inferredTagFindings(ctx, st, all[1], all)
	if err != nil || !handled || len(fs) != 1 {
		t.Fatalf("Ubuntu host: handled=%v err=%v findings=%+v", handled, err, fs)
	}
	if f := fs[0]; !strings.Contains(f.Title, "Ubuntu package, inferred") || !strings.Contains(f.Evidence, "22/tcp") ||
		!strings.Contains(f.Evidence, "credentialed scan settles it") || f.Confidence != "tentative" {
		t.Errorf("inferred finding: %+v", f)
	}

	cases := map[string][]store.ServiceInfo{
		// Debian 12 is only a span match for 2.4.57: too weak when the distribution itself is inferred.
		"span only": {ssh("10.0.0.2", "9.2p1 Debian 2+deb12u3"), web("10.0.0.2", "2.4.57")},
		// Two services disagree on the distribution.
		"conflicting evidence": {ssh("10.0.0.3", "8.9p1 Ubuntu 3ubuntu0.13"), {Address: "10.0.0.3", Port: 8080, Proto: "tcp", Product: "nginx", Version: "1.22.1", Extra: "(Debian)"}, web("10.0.0.3", "2.4.52")},
		"no evidence":          {ssh("10.0.0.4", "9.6"), web("10.0.0.4", "2.4.52")},
		// Evidence on another host does not count.
		"other host": {ssh("10.0.0.9", "8.9p1 Ubuntu 3ubuntu0.13"), web("10.0.0.5", "2.4.52")},
	}
	for name, all := range cases {
		s := all[len(all)-1]
		if fs, handled, err := inferredTagFindings(ctx, st, s, all); err != nil || handled {
			t.Errorf("%s: handled=%v err=%v findings=%+v", name, handled, err, fs)
		}
	}
	// A tagged banner is not inferred (distroTagFindings answers it).
	tagged := store.ServiceInfo{Address: "10.0.0.1", Port: 80, Proto: "tcp", Product: "Apache httpd", Version: "2.4.52", Extra: "(Ubuntu)"}
	if _, handled, _ := inferredTagFindings(ctx, st, tagged, []store.ServiceInfo{ssh("10.0.0.1", "8.9p1 Ubuntu 3ubuntu0.13"), tagged}); handled {
		t.Error("tagged banner went through inference")
	}
}
