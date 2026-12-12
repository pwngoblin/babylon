package store

import (
	"context"
	"path/filepath"
	"testing"

	"babylon/internal/correlate"
	"babylon/internal/model"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "f.db"))
	if err != nil {
		t.Fatal(err)
	}
	s := New(db)
	t.Cleanup(func() { s.Close() })
	return s
}

func TestFindingsMergeAcrossEnginesAndScans(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	a, _ := s.CreateScan(ctx, "a", "basic", []string{"x"}, map[string]any{})
	b, _ := s.CreateScan(ctx, "b", "basic", []string{"x"}, map[string]any{})
	cve := []string{"CVE-2021-41773"}
	fp := correlate.Fingerprint("10.0.0.5", 80, "tcp", cve, "whatever")

	// A version matcher says "tentative / medium" ...
	s1 := 6.0
	if err := s.RecordFinding(ctx, a, model.Finding{Fingerprint: fp, Address: "10.0.0.5", Port: 80, Proto: "tcp",
		Title: "Apache path traversal", Severity: "medium", CVSS: &s1, CVEs: cve, Confidence: model.ConfTentative,
		Detection: "version", Engine: "cpematch", EngineRef: "nvd", Evidence: "Apache 2.4.49"}); err != nil {
		t.Fatal(err)
	}
	// ... then Nuclei verifies it: stronger confidence, worse severity, higher CVSS.
	s2 := 7.5
	if err := s.RecordFinding(ctx, a, model.Finding{Fingerprint: fp, Address: "10.0.0.5", Port: 80, Proto: "tcp",
		Title: "Apache 2.4.49 traversal", Severity: "high", CVSS: &s2, CVEs: cve, Confidence: model.ConfConfirmed,
		Detection: "behaviour", Engine: "nuclei", EngineRef: "CVE-2021-41773", Evidence: "GET /cgi-bin/.%2e/ -> 200"}); err != nil {
		t.Fatal(err)
	}
	// A weaker re-report must not downgrade.
	if err := s.RecordFinding(ctx, a, model.Finding{Fingerprint: fp, Address: "10.0.0.5", Port: 80, Proto: "tcp",
		Title: "x", Severity: "low", Confidence: model.ConfTentative, Engine: "cpematch", EngineRef: "nvd", Evidence: "Apache 2.4.49"}); err != nil {
		t.Fatal(err)
	}
	rows, err := s.ListFindings(ctx, a, "")
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%v err=%v", rows, err)
	}
	r := rows[0]
	if r.Severity != "high" || r.Confidence != model.ConfConfirmed || r.Detection != "behaviour" || *r.CVSS != 7.5 ||
		len(r.Engines) != 2 || len(r.CVEs) != 1 || r.Title != "Apache 2.4.49 traversal" { // the verified report names it
		t.Fatalf("merge wrong: %+v", r)
	}
	// Same finding in a second scan shares the finding row (diffing basis).
	s.RecordFinding(ctx, b, model.Finding{Fingerprint: fp, Address: "10.0.0.5", Port: 80, Proto: "tcp", Title: "t", Severity: "high",
		Confidence: model.ConfConfirmed, Engine: "nuclei", EngineRef: "CVE-2021-41773"})
	var n int
	s.DB.QueryRow(`SELECT COUNT(*) FROM finding`).Scan(&n)
	if n != 1 {
		t.Fatalf("finding rows=%d, want 1 shared across scans", n)
	}
	// Confidence filtering hides, never deletes.
	hi, _ := s.ListFindings(ctx, a, model.ConfConfirmed)
	all, _ := s.ListFindings(ctx, a, "")
	if len(hi) != 1 || len(all) != 1 {
		t.Fatal("filter wrong")
	}
}

func TestEvidenceAccumulatesWithoutDuplicates(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	id, _ := s.CreateScan(ctx, "a", "basic", []string{"x"}, map[string]any{})
	f := model.Finding{Fingerprint: "fp1", Address: "10.0.0.5", Title: "Missing headers", Severity: "info", Engine: "nuclei", EngineRef: "hdrs"}
	for _, ev := range []string{"missing: hsts", "missing: csp", "missing: hsts", "missing: csp"} {
		f.Evidence = ev
		if err := s.RecordFinding(ctx, id, f); err != nil {
			t.Fatal(err)
		}
	}
	rows, _ := s.ListFindings(ctx, id, "")
	if rows[0].Evidence != "missing: hsts\nmissing: csp" {
		t.Fatalf("evidence=%q", rows[0].Evidence)
	}
}

func TestKBAndCheckRuns(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	id, _ := s.CreateScan(ctx, "a", "basic", []string{"x"}, map[string]any{})
	aid, _ := s.AssetID(ctx, "10.0.0.5")
	aid2, _ := s.AssetID(ctx, "10.0.0.5")
	if aid != aid2 {
		t.Fatal("AssetID must be stable")
	}
	s.SetKB(ctx, id, aid, "Services/redis", []int{6379}, "nmap")
	s.SetKB(ctx, id, aid, "Services/redis", []int{6379, 6380}, "nmap") // overwrite
	kb, _ := s.KB(ctx, id, aid)
	if string(kb["Services/redis"]) != "[6379,6380]" {
		t.Fatalf("kb=%v", kb)
	}
	s.RecordCheckRun(ctx, id, aid, "redis-noauth", "ran", "")
	s.RecordCheckRun(ctx, id, aid, "ftp-anon", "skipped", "no ftp service")
	c, _ := s.CheckRunCounts(ctx, id)
	if c["ran"] != 1 || c["skipped"] != 1 {
		t.Fatalf("counts=%v", c)
	}
}

func TestPackageFindingTextFollowsTheScanThatSawIt(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	a, _ := s.CreateScan(ctx, "a", "credentialed", []string{"x"}, map[string]any{})
	b, _ := s.CreateScan(ctx, "b", "credentialed", []string{"x"}, map[string]any{})
	c, _ := s.CreateScan(ctx, "c", "credentialed", []string{"x"}, map[string]any{})
	fp := correlate.Fingerprint("10.0.0.5", 0, "pkg:openssl", []string{"CVE-2026-1"}, "pkg:USN-1")
	rec := func(scan int64, ver string) {
		t.Helper()
		if err := s.RecordFinding(ctx, scan, model.Finding{Fingerprint: fp, Address: "10.0.0.5", Title: "CVE-2026-1: openssl " + ver,
			Family: "Outdated package", Severity: "high", Synopsis: "Installed openssl " + ver, Remediation: "Upgrade openssl from " + ver,
			Confidence: model.ConfConfirmed, Detection: "version", Engine: "audit", EngineRef: "osv:USN-1",
			Product: "openssl", Version: ver, Evidence: "installed " + ver}); err != nil {
			t.Fatal(err)
		}
	}
	rec(a, "1.0")
	rec(b, "1.1") // upgraded, still affected by the later fix
	rec(c, "1.1")
	title := func(scan int64) string {
		t.Helper()
		rows, err := s.ListFindings(ctx, scan, "")
		if err != nil || len(rows) != 1 {
			t.Fatalf("scan %d: %v %v", scan, err, rows)
		}
		r := rows[0]
		if r.Version == "" || r.Synopsis == "" || r.Remediation == "" {
			t.Fatalf("scan %d fields: %+v", scan, r)
		}
		return r.Title + "|" + r.Version + "|" + r.Remediation
	}
	if got := title(a); got != "CVE-2026-1: openssl 1.0|1.0|Upgrade openssl from 1.0" {
		t.Errorf("first scan: %s", got)
	}
	if got := title(b); got != "CVE-2026-1: openssl 1.1|1.1|Upgrade openssl from 1.1" {
		t.Errorf("second scan shows stale text: %s", got)
	}
	if got := title(c); got != "CVE-2026-1: openssl 1.1|1.1|Upgrade openssl from 1.1" {
		t.Errorf("third scan: %s", got)
	}
	// the finding is still one finding: identity and history are untouched
	var n int
	s.DB.QueryRow(`SELECT COUNT(*) FROM finding`).Scan(&n)
	if n != 1 {
		t.Errorf("findings = %d", n)
	}
	refs, _ := s.FindingRefs(ctx, b)
	if len(refs) != 1 || refs[0].Title != "CVE-2026-1: openssl 1.1" {
		t.Errorf("refs: %+v", refs)
	}
	// network version findings follow the scan that saw them too (Vulhub baseline: MySQL 5.5.23 CVEs were titled with the
	// MariaDB the lab had on the same port in an earlier scan); behaviour findings are never snapshotted
	fp2 := correlate.Fingerprint("10.0.0.5", 3306, "tcp", []string{"CVE-2026-2"}, "x")
	for i, scan := range []int64{a, b} {
		prod, ver := []string{"MariaDB", "MySQL"}[i], []string{"5.5.5-10.5.29", "5.5.23"}[i]
		s.RecordFinding(ctx, scan, model.Finding{Fingerprint: fp2, Address: "10.0.0.5", Port: 3306, Proto: "tcp", Title: "CVE-2026-2: " + prod + " " + ver,
			Severity: "high", Confidence: model.ConfFirm, Detection: "version", Engine: "cpematch", EngineRef: "nvd", Product: prod, Version: ver})
	}
	fp3 := correlate.Fingerprint("10.0.0.5", 80, "tcp", nil, "hdrs")
	for i, scan := range []int64{a, b} {
		s.RecordFinding(ctx, scan, model.Finding{Fingerprint: fp3, Address: "10.0.0.5", Port: 80, Proto: "tcp", Title: []string{"Missing headers", "Missing HSTS"}[i],
			Severity: "info", Detection: "behaviour", Engine: "nuclei", EngineRef: "hdrs", Product: "nginx", Version: "1.0"})
	}
	s.DB.QueryRow(`SELECT COUNT(*) FROM finding_snapshot`).Scan(&n)
	if n != 3 { // the audit finding in scans b and c, the cpematch finding in scan b; never the behaviour finding
		t.Errorf("snapshots = %d, want 3", n)
	}
	rows, _ := s.ListFindings(ctx, b, "")
	for _, r := range rows {
		if r.Port == 3306 && (r.Title != "CVE-2026-2: MySQL 5.5.23" || r.Product != "MySQL" || r.Version != "5.5.23") {
			t.Errorf("scan b shows stale network text: %+v", r)
		}
	}
	rows, _ = s.ListFindings(ctx, a, "")
	for _, r := range rows {
		if r.Port == 3306 && r.Title != "CVE-2026-2: MariaDB 5.5.5-10.5.29" {
			t.Errorf("scan a lost its own text: %+v", r)
		}
	}
}

// #136: confidence and severity follow the latest scan that saw the finding. A later scan whose engines are less
// certain (a matcher fix, a vendor range) lowers them; within one scan, reports still only merge upwards.
func TestConfidenceFollowsTheLatestScan(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	a, _ := s.CreateScan(ctx, "a", "basic", []string{"x"}, map[string]any{})
	b, _ := s.CreateScan(ctx, "b", "basic", []string{"x"}, map[string]any{})
	cve := []string{"CVE-2026-56449"}
	fp := correlate.Fingerprint("10.0.0.5", 80, "tcp", cve, "")
	rec := func(scan int64, conf, sev, engine, det string) {
		t.Helper()
		if err := s.RecordFinding(ctx, scan, model.Finding{Fingerprint: fp, Address: "10.0.0.5", Port: 80, Proto: "tcp",
			Title: "CVE-2026-56449: Apache httpd 2.4.49", Severity: sev, CVEs: cve, Confidence: conf, Detection: det,
			Engine: engine, EngineRef: engine}); err != nil {
			t.Fatal(err)
		}
	}
	get := func(scan int64) FindingRow {
		t.Helper()
		rows, _ := s.ListFindings(ctx, scan, "")
		if len(rows) != 1 {
			t.Fatalf("rows=%+v", rows)
		}
		return rows[0]
	}
	rec(a, model.ConfFirm, "high", "cpematch", "version")
	rec(b, model.ConfTentative, "medium", "cpematch", "version") // the fixed matcher is less sure
	if r := get(b); r.Confidence != model.ConfTentative || r.Severity != "medium" {
		t.Fatalf("a later, less certain scan must lower the finding: %+v", r)
	}
	rec(b, model.ConfTentative, "low", "cpematch", "version") // a retry in the same scan never lowers
	rec(b, model.ConfFirm, "medium", "pack", "version")       // another engine in the same scan raises
	if r := get(b); r.Confidence != model.ConfFirm || r.Severity != "medium" {
		t.Fatalf("within a scan reports merge upwards: %+v", r)
	}
	// Corroboration still needs both kinds of evidence in the same scan.
	c, _ := s.CreateScan(ctx, "c", "basic", []string{"x"}, map[string]any{})
	rec(c, model.ConfFirm, "high", "nuclei", "behaviour")
	if r := get(c); r.Confidence != model.ConfFirm {
		t.Fatalf("a version match from an earlier scan must not confirm this one: %+v", r)
	}
	rec(c, model.ConfFirm, "high", "cpematch", "version")
	if r := get(c); r.Confidence != model.ConfConfirmed {
		t.Fatalf("version and behaviour in one scan confirm: %+v", r)
	}
}

// A grouped finding's CVE list follows the latest scan too: CVEs a newer scan no longer reports (corrected advisory
// data or matcher) leave it, and reports within one scan add up.
func TestGroupedCVEListFollowsTheLatestScan(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	a, _ := s.CreateScan(ctx, "a", "basic", []string{"x"}, map[string]any{})
	b, _ := s.CreateScan(ctx, "b", "basic", []string{"x"}, map[string]any{})
	fp := correlate.Fingerprint("10.0.0.5", 8080, "tcp", nil, "distro-revision:nginx:1.22.1")
	rec := func(scan int64, cves ...string) {
		t.Helper()
		if err := s.RecordFinding(ctx, scan, model.Finding{Fingerprint: fp, Address: "10.0.0.5", Port: 8080, Proto: "tcp",
			Title: "nginx 1.22.1: CVEs fixed in package updates", Severity: "medium", CVEs: cves, Confidence: model.ConfTentative,
			Detection: "version", Engine: "banner-advisory", EngineRef: "distro-revision:nginx"}); err != nil {
			t.Fatal(err)
		}
	}
	cves := func(scan int64) []string {
		t.Helper()
		rows, _ := s.ListFindings(ctx, scan, "")
		if len(rows) != 1 {
			t.Fatalf("rows=%+v", rows)
		}
		return rows[0].CVEs
	}
	rec(a, "CVE-2022-41741", "CVE-2023-44487", "CVE-2024-7347")
	rec(b, "CVE-2023-44487", "CVE-2024-7347") // the newer scan no longer reports CVE-2022-41741
	if got := cves(b); len(got) != 2 {
		t.Fatalf("stale CVE kept: %v", got)
	}
	rec(b, "CVE-2025-0001") // a second report in the same scan adds
	if got := cves(b); len(got) != 3 {
		t.Fatalf("same-scan reports must add up: %v", got)
	}
}

// One CVE found by a version match and by a configuration check on the same port is one finding, named by the check
// (Terrapin: "CVE-2023-48795: OpenSSH 8.4" from CPE matching, then the SSH algorithm check that proves it).
func TestConfigCheckNamesTheCVEFindingAVersionMatchFoundFirst(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	a, _ := s.CreateScan(ctx, "a", "basic", []string{"x"}, map[string]any{})
	cve := []string{"CVE-2023-48795"}
	fp := correlate.Fingerprint("10.0.0.5", 22, "tcp", cve, "")
	rec := func(f model.Finding) {
		t.Helper()
		f.Fingerprint, f.Address, f.Port, f.Proto, f.CVEs = fp, "10.0.0.5", 22, "tcp", cve
		if err := s.RecordFinding(ctx, a, f); err != nil {
			t.Fatal(err)
		}
	}
	rec(model.Finding{Title: "CVE-2023-48795: OpenSSH 8.4", Severity: "medium", Confidence: model.ConfTentative, Detection: "version",
		Engine: "cpematch", EngineRef: "nvd", Product: "OpenSSH", Version: "8.4", Synopsis: "version match", Remediation: "upgrade"})
	rec(model.Finding{Title: "SSH Terrapin Prefix Truncation Weakness (CVE-2023-48795)", Severity: "medium", Confidence: model.ConfConfirmed,
		Detection: "config", Engine: "native", EngineRef: "ssh-weak-algorithms", Synopsis: "open to Terrapin"})
	// The web CPE pass reports the version match again later in the same scan: it must not bring its text back.
	rec(model.Finding{Title: "CVE-2023-48795: OpenSSH 8.4", Severity: "medium", Confidence: model.ConfTentative, Detection: "version",
		Engine: "cpematch", EngineRef: "nvd", Product: "OpenSSH", Version: "8.4"})
	rows, _ := s.ListFindings(ctx, a, "")
	if len(rows) != 1 {
		t.Fatalf("rows=%+v", rows)
	}
	r := rows[0]
	if r.Title != "SSH Terrapin Prefix Truncation Weakness (CVE-2023-48795)" || r.Confidence != model.ConfConfirmed ||
		r.Synopsis != "open to Terrapin" || r.Remediation != "upgrade" {
		t.Fatalf("got %+v", r)
	}
}

// A version-based pack finding names the version only in its title (no Version field): a later scan that sees another

// A non-CVE issue that a Nuclei template reported first and Babylon's own check reported too (one canonical
// fingerprint) is named by the check, and stays so when the template reports it again.
func TestNativeTextWinsOverTemplateOnMergedFinding(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	a, _ := s.CreateScan(ctx, "a", "full_unauth", []string{"x"}, map[string]any{})
	fp := correlate.Fingerprint("10.0.0.5", 13001, "tcp", nil, correlate.CheckKey("native", "BBL-HTTP-0025"))
	rec := func(f model.Finding) {
		t.Helper()
		f.Fingerprint, f.Address, f.Port, f.Proto = fp, "10.0.0.5", 13001, "tcp"
		if err := s.RecordFinding(ctx, a, f); err != nil {
			t.Fatal(err)
		}
	}
	tmpl := model.Finding{Title: "Grafana Unauthenticated Access", Severity: "high", Confidence: model.ConfConfirmed, Detection: "behaviour",
		Engine: "nuclei", EngineRef: "grafana-unauth-access", Synopsis: "template text"}
	rec(tmpl)
	rec(model.Finding{Title: "Grafana lists dashboards without login", Severity: "medium", Confidence: model.ConfConfirmed, Detection: "behaviour",
		Engine: "native", EngineRef: "BBL-HTTP-0025", Synopsis: "check text", Remediation: "disable anonymous access"})
	rec(tmpl)
	rows, _ := s.ListFindings(ctx, a, "")
	if len(rows) != 1 {
		t.Fatalf("rows=%+v", rows)
	}
	if r := rows[0]; r.Title != "Grafana lists dashboards without login" || r.Synopsis != "check text" || r.Severity != "high" {
		t.Fatalf("got %+v", r)
	}
}
