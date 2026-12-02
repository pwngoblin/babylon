package store

import (
	"context"
	"testing"

	"babylon/internal/model"
)

func TestDiffByCVEMatchesTheSameVulnerabilityWithDifferentIdentities(t *testing.T) {
	st := openPerfStore(t)
	ctx := context.Background()
	mk := func(name string) int64 {
		id, err := st.CreateScan(ctx, name, "basic", []string{"10.0.0.5"}, map[string]any{})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	rec := func(scan int64, fp, title string, port int, cves ...string) {
		t.Helper()
		err := st.RecordFinding(ctx, scan, model.Finding{Fingerprint: fp, Address: "10.0.0.5", Port: port, Proto: "tcp", Title: title,
			Severity: "high", CVEs: cves, Confidence: "firm", Detection: "version", Engine: "cpematch"})
		if err != nil {
			t.Fatal(err)
		}
	}
	native, imported := mk("native"), mk("imported")
	rec(native, "n1", "CVE-2021-41773: Apache httpd 2.4.49", 80, "CVE-2021-41773")
	rec(native, "n2", "CVE-2021-42013: Apache httpd 2.4.49", 80, "cve-2021-42013") // lower case in the source
	rec(native, "n3", "Weak SSH algorithms", 22)
	rec(imported, "i1", "Apache 2.4.49 path traversal (Nessus plugin name)", 80, "CVE-2021-41773")
	rec(imported, "i2", "Apache RCE", 80, "CVE-2021-42013")
	rec(imported, "i3", "Some new thing", 8080, "CVE-2024-0001")

	byID, err := st.DiffScans(ctx, native, imported)
	if err != nil {
		t.Fatal(err)
	}
	if len(byID.Persisting) != 0 {
		t.Fatalf("by identity nothing lines up (that is the problem being solved): %+v", byID)
	}
	d, err := st.DiffScansByCVE(ctx, native, imported)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Persisting) != 2 || len(d.New) != 1 || d.New[0].Port != 8080 || len(d.Resolved) != 1 || d.Resolved[0].Title != "Weak SSH algorithms" {
		t.Fatalf("persisting=%d new=%d resolved=%d: %+v", len(d.Persisting), len(d.New), len(d.Resolved), d)
	}
}
