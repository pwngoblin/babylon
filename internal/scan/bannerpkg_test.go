package scan

import (
	"context"
	"strings"
	"testing"

	"babylon/internal/store"
)

func TestSSHBannerPackageReadsStockDebianAndUbuntuBuilds(t *testing.T) {
	for _, c := range []struct {
		banner, os, ver, installed string
		ok                         bool
	}{
		{"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10", "debian", "12", "1:9.2p1-2+deb12u10", true},
		{"SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u3", "debian", "11", "1:8.4p1-5+deb11u3", true},
		{"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.13", "ubuntu", "20.04", "1:8.2p1-4ubuntu0.13", true},
		{"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.18", "ubuntu", "22.04", "1:8.9p1-3ubuntu0.18", true},
		{"SSH-2.0-OpenSSH_9.1", "", "", "", false},                     // Alpine: no package suffix
		{"SSH-2.0-OpenSSH_8.0", "", "", "", false},                     // Rocky: no package suffix
		{"SSH-2.0-OpenSSH_9.2p1 Debian-2", "", "", "", false},          // no debNuN: the release is not stated
		{"SSH-2.0-OpenSSH_8.3p1 Ubuntu-1ubuntu0.1", "", "", "", false}, // upstream not in the table (a PPA or backport)
		{"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4", "", "", "", false},          // not an ubuntu revision
		{"SSH-2.0-dropbear_2022.83", "", "", "", false},
		{"", "", "", "", false},
	} {
		os, ver, inst, ok := sshBannerPackage(c.banner)
		if ok != c.ok || os != c.os || ver != c.ver || inst != c.installed {
			t.Errorf("%q: got (%s, %s, %s, %v), want (%s, %s, %s, %v)", c.banner, os, ver, inst, ok, c.os, c.ver, c.installed, c.ok)
		}
	}
}

func seedOpenSSH(t *testing.T, st *store.Store) {
	t.Helper()
	err := st.ReplaceOSVEcosystem(context.Background(), "Debian", []store.OSVRecord{
		{ID: "DSA-1", Aliases: []string{"CVE-2024-0001"}, Summary: "bug in openssh", Affected: []store.OSVAffected{{Ecosystem: "Debian:12", Package: "openssh", Introduced: "0", Fixed: "1:9.2p1-2+deb12u11"}}},
		{ID: "DSA-2", Aliases: []string{"CVE-2024-0002"}, Summary: "old bug", Affected: []store.OSVAffected{{Ecosystem: "Debian:12", Package: "openssh", Introduced: "0", Fixed: "1:9.2p1-2+deb12u5"}}},
	}, store.FeedInfo{Name: "osv:Debian"})
	if err != nil {
		t.Fatal(err)
	}
}

func TestBannerAdvisoryFindingsUseTheDistributionsFixedVersions(t *testing.T) {
	db, _ := store.Open(":memory:")
	st := store.New(db)
	defer st.Close()
	seedOpenSSH(t, st)
	svc := func(banner string) store.ServiceInfo {
		return store.ServiceInfo{Address: "10.0.0.5", Port: 22, Proto: "tcp", Banner: banner}
	}
	// deb12u10 is older than the u11 fix but newer than the u5 fix: exactly one CVE applies (a backport is honoured)
	fs, handled, err := bannerAdvisoryFindings(context.Background(), st, svc("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10"))
	if err != nil || !handled || len(fs) != 1 {
		t.Fatalf("handled=%v err=%v findings=%d", handled, err, len(fs))
	}
	f := fs[0]
	if f.CVEs[0] != "CVE-2024-0001" || f.Port != 22 || f.Engine != "banner-advisory" || f.Confidence != "firm" || !strings.Contains(f.Evidence, "SSH banner:") {
		t.Errorf("%+v", f)
	}
	// fully patched build: handled, and no findings (not a fallback to guessing)
	fs, handled, _ = bannerAdvisoryFindings(context.Background(), st, svc("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u11"))
	if !handled || len(fs) != 0 {
		t.Errorf("patched build: handled=%v findings=%d", handled, len(fs))
	}
}

func TestBannerAdvisoryFallsBackWhenThereIsNoAdvisoryData(t *testing.T) {
	db, _ := store.Open(":memory:")
	st := store.New(db)
	defer st.Close()
	// no OSV data at all: must NOT report 'handled' (that would turn missing data into a clean result)
	_, handled, err := bannerAdvisoryFindings(context.Background(), st, store.ServiceInfo{Address: "10.0.0.5", Port: 22, Proto: "tcp", Banner: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10"})
	if err != nil || handled {
		t.Fatalf("handled=%v err=%v", handled, err)
	}
	// not a stock banner: not handled either
	if _, handled, _ := bannerAdvisoryFindings(context.Background(), st, store.ServiceInfo{Banner: "SSH-2.0-OpenSSH_9.1"}); handled {
		t.Error("an unlabelled banner must fall back to version matching")
	}
}
