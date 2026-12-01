package group

import (
	"testing"

	"babylon/internal/store"
)

func pkgRow(id int64, host, cve string) store.FindingRow {
	return store.FindingRow{ID: id, Address: host, Family: "Outdated package", Title: cve + ": apache2", CVEs: []string{cve},
		Severity: "high", Confidence: "confirmed", Detection: "version", Engines: []string{"audit"}}
}

func portRow(id int64, host string, port int, engine string, cves ...string) store.FindingRow {
	return store.FindingRow{ID: id, Address: host, Port: port, Proto: "tcp", Title: "template", CVEs: cves,
		Severity: "high", Confidence: "confirmed", Detection: "behaviour", Engines: []string{engine}}
}

func TestMergeFoldsSameCVESeenFromNetworkAndPackage(t *testing.T) {
	rows := []store.FindingRow{pkgRow(1, "h1", "CVE-1"), portRow(2, "h1", 80, "nuclei", "CVE-1")}
	kept, also, folded := Merge(rows)
	if len(kept) != 1 || kept[0].ID != 1 || len(folded) != 1 || folded[0].ID != 2 {
		t.Fatalf("kept=%v folded=%v", kept, folded)
	}
	if len(also[1]) != 1 || also[1][0].Port != 80 || also[1][0].FindingID != 2 {
		t.Fatalf("also=%+v", also)
	}
	if len(kept[0].Engines) != 2 {
		t.Errorf("merged item must list both engines: %v", kept[0].Engines)
	}
	if len(rows[0].Engines) != 1 {
		t.Error("input rows must not be mutated")
	}
}

func TestMergeKeepsWhatItCannotProve(t *testing.T) {
	cases := map[string][]store.FindingRow{
		"different host":               {pkgRow(1, "h1", "CVE-1"), portRow(2, "h2", 80, "nuclei", "CVE-1")},
		"different CVE":                {pkgRow(1, "h1", "CVE-1"), portRow(2, "h1", 80, "nuclei", "CVE-2")},
		"partial overlap":              {pkgRow(1, "h1", "CVE-1"), portRow(2, "h1", 80, "nuclei", "CVE-1", "CVE-9")},
		"no CVE on port row":           {pkgRow(1, "h1", "CVE-1"), portRow(2, "h1", 80, "native")},
		"config rule is not a package": {{ID: 1, Address: "h1", Family: "Local configuration", CVEs: []string{"CVE-1"}}, portRow(2, "h1", 80, "nuclei", "CVE-1")},
	}
	for name, rows := range cases {
		kept, also, folded := Merge(rows)
		if len(kept) != len(rows) || len(also) != 0 || len(folded) != 0 {
			t.Errorf("%s: kept=%d also=%v folded=%d, want no merge", name, len(kept), also, len(folded))
		}
	}
}

func TestMergeMultiCVETemplateCoveredByTwoPackageFindings(t *testing.T) {
	rows := []store.FindingRow{pkgRow(1, "h1", "CVE-1"), pkgRow(2, "h1", "CVE-2"), portRow(3, "h1", 443, "nuclei", "CVE-1", "CVE-2")}
	kept, also, folded := Merge(rows)
	if len(kept) != 2 || len(folded) != 1 || len(also[1]) != 1 || len(also[2]) != 1 {
		t.Fatalf("kept=%d folded=%d also=%+v", len(kept), len(folded), also)
	}
}

func TestMergeKeepsKEVAndExploitSignalsAndOrder(t *testing.T) {
	p := pkgRow(1, "h1", "CVE-1")
	n := portRow(2, "h1", 80, "nuclei", "CVE-1")
	n.KEV, n.Exploits = true, []string{"metasploit"}
	other := portRow(3, "h1", 22, "nmap")
	kept, _, _ := Merge([]store.FindingRow{other, p, n})
	if len(kept) != 2 || kept[0].ID != 3 || kept[1].ID != 1 {
		t.Fatalf("order must be preserved: %+v", kept)
	}
	if !kept[1].KEV || len(kept[1].Exploits) != 1 {
		t.Errorf("signals lost: %+v", kept[1])
	}
}
