package scan

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"babylon/internal/store"
)

func TestDBBuildReadsDistributionHandshakes(t *testing.T) {
	for _, c := range []struct {
		name                            string
		s                               store.ServiceInfo
		distro, rel, src, up, installed string
		ok                              bool
	}{
		{"ubuntu mysql", store.ServiceInfo{Product: "MySQL", Version: "8.0.46-0ubuntu0.22.04.6"}, "Ubuntu", "22.04", "mysql-8.0", "8.0.46", "8.0.46-0ubuntu0.22.04.6", true},
		{"debian mariadb", store.ServiceInfo{Product: "MariaDB", Version: "5.5.5-10.11.19", Banner: `d\x00\x00\x00\x0A5.5.5-10.11.19-MariaDB-0+deb12u1\x00\x0A`}, "Debian", "12", "mariadb", "10.11.19", "10.11.19-0+deb12u1", true},
		{"debian mariadb, no release", store.ServiceInfo{Product: "MariaDB", Banner: `\x0A5.5.5-10.11.3-MariaDB-1\x00`}, "Debian", "", "mariadb", "10.11.3", "10.11.3-1", true},
		{"ubuntu 22.04 mariadb is named by branch", store.ServiceInfo{Product: "MariaDB", Banner: `5.5.5-10.6.12-MariaDB-0ubuntu0.22.04.1\x00`}, "Ubuntu", "22.04", "mariadb-10.6", "10.6.12", "10.6.12-0ubuntu0.22.04.1", true},
		{"mariadb's own repository", store.ServiceInfo{Product: "MariaDB", Banner: `5.5.5-10.11.6-MariaDB-1:10.11.6+maria~deb12\x00`}, "", "", "", "", "", false},
		{"oracle mysql build", store.ServiceInfo{Product: "MySQL", Version: "8.0.36"}, "", "", "", "", "", false},
		{"not a database", store.ServiceInfo{Product: "nginx", Version: "1.18.0"}, "", "", "", "", "", false},
	} {
		b, ok := dbBuild(c.s)
		if ok != c.ok || b.distro != c.distro || b.release != c.rel || b.src != c.src || b.upstream != c.up || b.installed != c.installed {
			t.Errorf("%s: got %+v %v", c.name, b, ok)
		}
	}
}

func TestPHPBuildReadsUbuntuRevisionOnly(t *testing.T) {
	b, ok := phpBuild("\n  Date: Fri\n  Server: Apache/2.4.52 (Ubuntu)\n  X-Powered-By: PHP/8.1.2-1ubuntu2.29\n  Content-Type: text/html")
	if !ok || b.src != "php8.1" || b.installed != "8.1.2-1ubuntu2.29" || b.upstream != "8.1.2" || b.distro != "Ubuntu" || b.release != "" {
		t.Errorf("got %+v %v", b, ok)
	}
	for _, h := range []string{"X-Powered-By: PHP/8.2.36", "X-Powered-By: PHP/8.3.1-1+0~20240101.1+debian12~1.gbp", ""} {
		if _, ok := phpBuild(h); ok {
			t.Errorf("%q must not be read as a distribution build", h)
		}
	}
}

func seedBuilds(t *testing.T, st *store.Store) {
	t.Helper()
	err := st.ReplaceOSVEcosystem(context.Background(), "Ubuntu", []store.OSVRecord{
		{ID: "UBUNTU-CVE-2025-0001", Aliases: []string{"CVE-2025-0001"}, Summary: "fixed in a later update", Affected: []store.OSVAffected{
			{Ecosystem: "Ubuntu:22.04:LTS", Package: "mysql-8.0", Introduced: "0", Fixed: "8.0.47-0ubuntu0.22.04.1"}}},
		{ID: "UBUNTU-CVE-2025-0002", Aliases: []string{"CVE-2025-0002"}, Summary: "already fixed", Affected: []store.OSVAffected{
			{Ecosystem: "Ubuntu:22.04:LTS", Package: "mysql-8.0", Introduced: "0", Fixed: "8.0.40-0ubuntu0.22.04.1"}}},
	}, store.FeedInfo{Name: "osv:Ubuntu"})
	if err != nil {
		t.Fatal(err)
	}
	// Debian mariadb carries epoch 1, and one Debian 13 record lacks it: that must not make 13 a candidate for 10.11.3.
	a := func(eco, fixed string) store.OSVAffected {
		return store.OSVAffected{Ecosystem: eco, Package: "mariadb", Introduced: "0", Fixed: fixed}
	}
	err = st.ReplaceOSVEcosystem(context.Background(), "Debian", []store.OSVRecord{
		{ID: "DEBIAN-CVE-2023-0010", Aliases: []string{"CVE-2023-0010"}, Summary: "fixed at the upload", Affected: []store.OSVAffected{a("Debian:12", "1:10.11.3-1"), a("Debian:13", "1:10.11.3-1")}},
		{ID: "DEBIAN-CVE-2023-0011", Aliases: []string{"CVE-2023-0011"}, Summary: "fixed in a bookworm update", Affected: []store.OSVAffected{a("Debian:12", "1:10.11.6-0+deb12u1"), a("Debian:13", "1:10.11.6-1")}},
		{ID: "DEBIAN-CVE-2026-0012", Aliases: []string{"CVE-2026-0012"}, Summary: "trixie only", Affected: []store.OSVAffected{a("Debian:13", "11.8.6-0+deb13u1")}},
	}, store.FeedInfo{Name: "osv:Debian"})
	if err != nil {
		t.Fatal(err)
	}
}

func TestBuildFindingsMatchTheExactBuild(t *testing.T) {
	db, _ := store.Open(":memory:")
	st := store.New(db)
	defer st.Close()
	seedBuilds(t, st)
	ctx := context.Background()

	s := store.ServiceInfo{Address: "10.0.0.5", Port: 3306, Proto: "tcp", Product: "MySQL", Version: "8.0.46-0ubuntu0.22.04.6"}
	b, _ := dbBuild(s)
	fs, handled, err := buildFindings(ctx, st, s, b)
	if err != nil || !handled || len(fs) != 1 || fs[0].CVEs[0] != "CVE-2025-0001" || fs[0].Port != 3306 || fs[0].Confidence != "firm" ||
		fs[0].Engine != "banner-advisory" || !strings.Contains(fs[0].Evidence, "MySQL handshake") {
		t.Fatalf("MySQL: handled=%v err=%v findings=%+v", handled, err, fs)
	}

	// No release in the build: Debian 12 is found from the data (13 is not, despite its epoch-less record), and the
	// epoch is added back, so 1:10.11.3-1 is affected only by the bookworm update.
	s = store.ServiceInfo{Address: "10.0.0.5", Port: 3306, Proto: "tcp", Product: "MariaDB", Banner: `5.5.5-10.11.3-MariaDB-1\x00`}
	b, _ = dbBuild(s)
	fs, handled, err = buildFindings(ctx, st, s, b)
	if err != nil || !handled || len(fs) != 1 || fs[0].CVEs[0] != "CVE-2023-0011" {
		t.Fatalf("MariaDB: handled=%v err=%v findings=%+v", handled, err, fs)
	}

	// No data for the package: not handled, so upstream matching runs
	s = store.ServiceInfo{Address: "10.0.0.5", Port: 3306, Proto: "tcp", Product: "MySQL", Version: "5.7.42-0ubuntu0.18.04.1"}
	b, _ = dbBuild(s)
	if _, handled, err := buildFindings(ctx, st, s, b); err != nil || handled {
		t.Errorf("no data: handled=%v err=%v", handled, err)
	}
}

func TestPHPDistroFindings(t *testing.T) {
	db, _ := store.Open(":memory:")
	st := store.New(db)
	defer st.Close()
	err := st.ReplaceOSVEcosystem(context.Background(), "Ubuntu", []store.OSVRecord{
		{ID: "UBUNTU-CVE-2024-0100", Aliases: []string{"CVE-2024-0100"}, Summary: "php update", Affected: []store.OSVAffected{
			{Ecosystem: "Ubuntu:22.04:LTS", Package: "php8.1", Introduced: "0", Fixed: "8.1.2-1ubuntu2.20"}}},
	}, store.FeedInfo{Name: "osv:Ubuntu"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	base := store.ServiceInfo{Address: "10.0.0.5", Port: 80, Proto: "tcp", Product: "Apache httpd", Version: "2.4.52", Extra: "(Ubuntu)"}
	kb := func(headers string) map[string]json.RawMessage {
		raw, _ := json.Marshal(headers)
		return map[string]json.RawMessage{"Script/80/tcp/http-headers": raw}
	}
	// the exact build: 2.29 is past the 2.20 fix
	fs, handled, err := phpDistroFindings(ctx, st, base, "8.1.2", kb("X-Powered-By: PHP/8.1.2-1ubuntu2.29"))
	if err != nil || !handled || len(fs) != 0 {
		t.Errorf("patched build: handled=%v err=%v findings=%+v", handled, err, fs)
	}
	fs, handled, err = phpDistroFindings(ctx, st, base, "8.1.2", kb("X-Powered-By: PHP/8.1.2-1ubuntu2.14"))
	if err != nil || !handled || len(fs) != 1 || fs[0].CVEs[0] != "CVE-2024-0100" {
		t.Errorf("old build: handled=%v err=%v findings=%+v", handled, err, fs)
	}
	// no revision in the header: the server's tag gives one grouped, tentative finding
	fs, handled, err = phpDistroFindings(ctx, st, base, "8.1.2", nil)
	if err != nil || !handled || len(fs) != 1 || fs[0].Confidence != "tentative" || !strings.Contains(fs[0].Title, "PHP 8.1.2") {
		t.Errorf("tag: handled=%v err=%v findings=%+v", handled, err, fs)
	}
	// neither: upstream matching
	untagged := base
	untagged.Extra = ""
	if _, handled, err := phpDistroFindings(ctx, st, untagged, "8.1.2", nil); err != nil || handled {
		t.Errorf("untagged: handled=%v err=%v", handled, err)
	}
}
