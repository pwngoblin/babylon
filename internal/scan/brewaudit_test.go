package scan

import (
	"context"
	"strings"
	"testing"

	"babylon/internal/audit"
	"babylon/internal/matcher"
	"babylon/internal/model"
)

func TestBrewIdentityNormalisesFormulaNames(t *testing.T) {
	for _, c := range []struct{ name, ver, vendor, product, want string }{
		{"openssl@3", "3.4.0_1", "openssl", "openssl", "3.4.0"},
		{"python@3.12", "3.12.15", "python", "python", "3.12.15"},
		{"node", "26.11.0", "nodejs", "node.js", "26.11.0"},
		{"libssh2", "1.11.1_7", "", "libssh2", "1.11.1"}, // not in the alias table: looked up by its own name
	} {
		v, p, ver := brewIdentity(c.name, c.ver)
		if v != c.vendor || p != c.product || ver != c.want {
			t.Errorf("%s %s: got (%s, %s, %s)", c.name, c.ver, v, p, ver)
		}
	}
}

// NVD writes one range across branches ("< 3.13.11"); python 3.12 has its own fixed releases.
func TestSameBranchOnlyKeepsRangesEndingInTheFormulasOwnBranch(t *testing.T) {
	hit := func(rng, fixed string) matcher.Hit { return matcher.Hit{Range: rng, FixedIn: fixed} }
	for _, c := range []struct {
		name string
		h    matcher.Hit
		want bool
	}{
		{"python@3.12", hit("< 3.13.11", "3.13.11"), false}, // a different branch fixed it: says nothing about 3.12
		{"python@3.12", hit("<= 3.14.4", ""), false},
		{"python@3.12", hit("< 3.12.12", "3.12.12"), true},
		{"openssl@4", hit(">= 4.1.0, < 4.1.1", "4.1.1"), true},
		{"openssl@3", hit("< 4.1.1", "4.1.1"), false},
		{"python@3.12", hit("", ""), false},   // no upper bound: cannot tell
		{"ffmpeg", hit("<= 9.0.2", ""), true}, // not a branch formula: not filtered
	} {
		if got := sameBranch(c.name, c.h); got != c.want {
			t.Errorf("%s %+v: %v, want %v", c.name, c.h, got, c.want)
		}
	}
}

func TestBrewAuditReportsTentativeFindingsAndSkipsAmbiguousNames(t *testing.T) {
	st, id := cpeStore(t)
	ctx := context.Background()
	assetID, _ := st.AssetID(ctx, "10.0.0.5")
	pkgs := []audit.Package{
		{Name: "httpd", Version: "2.4.49", SrcName: "httpd", SrcVersion: "2.4.49"}, // alias table: apache:http_server
		{Name: "vsftpd", Version: "3.0.5"},                                         // one vendor has it, but this version is not affected
		{Name: "no-such-formula", Version: "1.0"},                                  // not in NVD
	}
	if err := brewAudit(ctx, st, id, assetID, "10.0.0.5", pkgs); err != nil {
		t.Fatal(err)
	}
	rows, _ := st.ListFindings(ctx, id, "")
	var cves []string
	for _, r := range rows {
		if r.Confidence != model.ConfTentative || len(r.Engines) != 1 || r.Engines[0] != "homebrew-audit" || !strings.Contains(r.Evidence, "not a CPE name") {
			t.Errorf("a brew finding must be tentative, attributed and caveated: %+v", r)
		}
		cves = append(cves, r.CVEs...)
	}
	if len(cves) != 2 { // CVE-2021-41773 (= 2.4.49) and CVE-2021-42013 (>= 2.4.49, < 2.4.51)
		t.Fatalf("cves = %v", cves)
	}
	runs, _ := st.ListCheckRuns(ctx, id)
	found := false
	for _, r := range runs {
		if r.CheckID == checkBrewAudit && r.State == "ran" && strings.Contains(r.Reason, "not in NVD") {
			found = true
		}
	}
	if !found {
		t.Errorf("the check run must say what was not checked: %+v", runs)
	}
}

func TestBrewAuditWithNoPackagesIsSkippedNotClean(t *testing.T) {
	st, id := cpeStore(t)
	ctx := context.Background()
	assetID, _ := st.AssetID(ctx, "10.0.0.5")
	_ = brewAudit(ctx, st, id, assetID, "10.0.0.5", nil)
	runs, _ := st.ListCheckRuns(ctx, id)
	for _, r := range runs {
		if r.CheckID == checkBrewAudit && r.State != "skipped" {
			t.Errorf("no packages must be 'skipped', got %+v", r)
		}
	}
}
