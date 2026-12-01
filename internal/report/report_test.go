package report

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"babylon/internal/model"
	"babylon/internal/store"
)

func seed(t *testing.T) (*store.Store, int64) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(db)
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	id, _ := st.CreateScan(ctx, "Quarterly *scan*", "basic", []string{"10.0.0.0/24"}, map[string]any{})
	st.IngestHost(ctx, id, model.Host{Address: "10.0.0.5", State: "up", OS: &model.OSGuess{Name: "Linux 5"}, Ports: []model.Port{
		{Number: 443, Proto: "tcp", State: "open", Service: model.Service{Name: "http", Product: "nginx", Version: "1.16.0"},
			TLS: &model.TLS{Weak: []string{"TLSv1.0 is enabled (deprecated protocol)"}}}}})
	cvss := 9.8
	st.RecordFinding(ctx, id, model.Finding{Fingerprint: "a", Address: "10.0.0.5", Port: 443, Proto: "tcp", Title: "Critical bug", Severity: "critical",
		CVSS: &cvss, CVEs: []string{"CVE-2021-1"}, Confidence: model.ConfConfirmed, Engine: "nuclei", EngineRef: "a", Remediation: "Upgrade", Evidence: "proof with ``` fence"})
	st.RecordFinding(ctx, id, model.Finding{Fingerprint: "b", Address: "10.0.0.5", Port: 443, Proto: "tcp", Title: "=HYPERLINK(\"http://evil\")", Severity: "medium",
		Confidence: model.ConfTentative, Detection: "version", Engine: "nuclei", EngineRef: "b", Remediation: "@SUM(A1)", Description: "<script>alert(1)</script> [x](javascript:alert(1))"})
	st.RecordFinding(ctx, id, model.Finding{Fingerprint: "c", Address: "10.0.0.5", Title: "Detected nginx", Severity: "info", Confidence: model.ConfConfirmed, Engine: "nuclei", EngineRef: "c"})
	st.RecordCheckRun(ctx, id, 1, "redis-unauth", "skipped", "no redis-info result")
	return st, id
}

func TestBuildAccuracyFiltersViewNotData(t *testing.T) {
	st, id := seed(t)
	normal, err := Build(context.Background(), st, id, "normal")
	if err != nil {
		t.Fatal(err)
	}
	avoid, _ := Build(context.Background(), st, id, "avoid-false-alarms")
	if len(normal.Findings) != 3 || len(avoid.Findings) != 2 {
		t.Fatalf("normal=%d avoid=%d findings", len(normal.Findings), len(avoid.Findings))
	}
	if avoid.Summary.Possible != 1 || !avoid.Summary.PossibleHidden || avoid.Summary.Verified != 1 || avoid.Summary.Informational != 1 {
		t.Fatalf("summary=%+v", avoid.Summary)
	}
	// Hiding never deletes: the same data is still there.
	if again, _ := Build(context.Background(), st, id, "normal"); len(again.Findings) != 3 {
		t.Fatal("accuracy filtering must not remove stored findings")
	}
	if len(normal.Hosts) != 1 || normal.Hosts[0].Services[0].Product != "nginx" || len(normal.Hosts[0].Services[0].TLSWeak) != 1 {
		t.Fatalf("hosts=%+v", normal.Hosts)
	}
	if normal.Coverage.CheckRuns["skipped"] != 1 || len(normal.Coverage.Skipped) != 1 {
		t.Fatalf("coverage=%+v", normal.Coverage)
	}
}

func TestJSONRoundTrip(t *testing.T) {
	st, id := seed(t)
	r, _ := Build(context.Background(), st, id, "normal")
	var buf bytes.Buffer
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil || back.SchemaVersion != SchemaVersion || len(back.Findings) != 3 {
		t.Fatalf("err=%v back=%+v", err, back.Summary)
	}
}

func TestMarkdownNeutralizesHostileContent(t *testing.T) {
	st, id := seed(t)
	r, _ := Build(context.Background(), st, id, "normal")
	var buf bytes.Buffer
	if err := WriteMarkdown(&buf, r); err != nil {
		t.Fatal(err)
	}
	md := buf.String()
	if strings.Contains(md, "<script>") {
		t.Error("raw <script> leaked into markdown")
	}
	if strings.Contains(md, "[x](javascript:") {
		t.Error("markdown link with javascript: URL leaked")
	}
	if !strings.Contains(md, "Quarterly \\*scan\\*") {
		t.Error("scan name must be escaped")
	}
	// Evidence containing ``` must be wrapped in a longer fence.
	if !strings.Contains(md, "````\nproof with ``` fence\n````") {
		t.Errorf("evidence fence too short:\n%s", md)
	}
	for _, want := range []string{"## Executive summary", "| critical | 1 |", "## Possible findings (version-based, unverified)", "## Coverage", "redis-unauth"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
	// Severity ordering: the critical finding comes before the possible one.
	if strings.Index(md, "Critical bug") > strings.Index(md, "Possible findings") {
		t.Error("verified findings must precede possible ones")
	}
}

func TestCSVNeutralizesFormulas(t *testing.T) {
	st, id := seed(t)
	r, _ := Build(context.Background(), st, id, "normal")
	var buf bytes.Buffer
	if err := WriteCSV(&buf, r); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil || len(rows) != 4 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	for _, row := range rows[1:] {
		for _, cell := range row {
			if cell != "" && strings.ContainsAny(cell[:1], "=+-@") {
				t.Errorf("formula-capable cell not neutralized: %q", cell)
			}
		}
	}
	if rows[1][0] != "critical" {
		t.Errorf("csv must be severity-sorted, first row=%v", rows[1])
	}
}

func TestWriteHTMLSelfContainedAndEscaped(t *testing.T) {
	r := &Report{
		Scan:    ScanInfo{ID: 1, Targets: []string{"10.0.0.1"}, Accuracy: "normal"},
		Summary: Summary{FindingsBySev: map[string]int{"high": 1}},
		Hosts:   []Host{{Address: "10.0.0.1", Services: []Service{{Port: 80, Proto: "tcp"}}}},
		Findings: []Finding{{Severity: "high", Confidence: "firm", Title: "<script>alert(1)</script>", Host: "10.0.0.1",
			Family: "Brand new family", Evidence: "</pre><img src=x onerror=alert(1)>", KEV: true}},
		Groups: []Group{{Title: "Apache 2.4.49", Host: "10.0.0.1", Port: 80, Proto: "tcp", CVEs: []string{"CVE-1", "CVE-2"}, Fix: "Upgrade."}},
	}
	var b strings.Builder
	if err := WriteHTML(&b, r); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, bad := range []string{"<script", "<img src=x", "http://", "https://", "<link", "src=\"http"} {
		if strings.Contains(out, bad) {
			t.Errorf("output contains %q", bad)
		}
	}
	for _, want := range []string{"Brand new family", "Apache 2.4.49", "2 CVEs", "&lt;script&gt;"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q", want)
		}
	}
}

func TestWriteNessus(t *testing.T) {
	cvss := 9.8
	r := &Report{Scan: ScanInfo{ID: 7, Template: "basic", StartedAt: "2026-11-23T10:00:00Z"},
		Hosts: []Host{{Address: "10.0.0.5", OS: "Linux", Services: []Service{{Port: 80, Proto: "tcp", Name: "http"}}}, {Address: "10.0.0.6"}},
		Findings: []Finding{{Severity: "critical", Title: "Evil \x00 <b>title</b>", Host: "10.0.0.5", Port: 80, Proto: "tcp", Family: "Web",
			CVEs: []string{"CVE-2021-41773"}, CVSS: &cvss, KEV: true, Description: "d\x01", Evidence: "]]> & stuff"}}}
	var b bytes.Buffer
	if err := WriteNessus(&b, r); err != nil {
		t.Fatal(err)
	}
	var d struct {
		Report struct {
			Hosts []struct {
				Name  string `xml:"name,attr"`
				Items []struct {
					Severity int    `xml:"severity,attr"`
					Plugin   int    `xml:"pluginID,attr"`
					Svc      string `xml:"svc_name,attr"`
					CVE      string `xml:"cve"`
					Name     string `xml:"pluginName,attr"`
				} `xml:"ReportItem"`
			} `xml:"ReportHost"`
		} `xml:"Report"`
	}
	if err := xml.Unmarshal(b.Bytes(), &d); err != nil {
		t.Fatalf("output is not well-formed XML: %v\n%s", err, b.String())
	}
	if len(d.Report.Hosts) != 2 || d.Report.Hosts[0].Name != "10.0.0.5" {
		t.Fatalf("hosts: %+v", d.Report.Hosts)
	}
	it := d.Report.Hosts[0].Items[0]
	if it.Severity != 4 || it.CVE != "CVE-2021-41773" || it.Svc != "http" || it.Plugin < 9_000_000 || strings.ContainsRune(it.Name, 0) {
		t.Errorf("item: %+v", it)
	}
}

func TestTriagedFindingsLeaveTheCountsAndAreListed(t *testing.T) {
	st, id := seed(t)
	ctx := context.Background()
	fs, _ := st.ListFindings(ctx, id, "")
	var crit int64
	for _, f := range fs {
		if f.Severity == "critical" {
			crit = f.ID
		}
	}
	exp := time.Now().Add(48 * time.Hour)
	if err := st.SetTriage(ctx, crit, store.TriageAcceptedRisk, "patch window next week", &exp, time.Now()); err != nil {
		t.Fatal(err)
	}
	r, err := Build(ctx, st, id, "normal")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range r.Findings {
		if f.Severity == "critical" {
			t.Fatal("triaged finding is still in the findings list")
		}
	}
	if len(r.Triaged) != 1 || r.Triaged[0].Reason != "patch window next week" || r.Summary.Triaged != 1 || r.Summary.FindingsBySev["critical"] != 0 {
		t.Fatalf("triaged=%+v summary=%+v", r.Triaged, r.Summary)
	}
	var b bytes.Buffer
	if err := WriteMarkdown(&b, r); err != nil || !strings.Contains(b.String(), "Triaged findings (1") {
		t.Fatalf("markdown lacks the triaged section: %v", err)
	}
	// Once the decision lapses the finding returns with a note.
	st.DB.Exec(`UPDATE triage SET expires_at=?`, time.Now().Add(-time.Hour).UTC().Format(time.RFC3339))
	r, _ = Build(ctx, st, id, "normal")
	back := false
	for _, f := range r.Findings {
		back = back || (f.Severity == "critical" && strings.Contains(f.TriageNote, "expired"))
	}
	if !back || len(r.Triaged) != 0 {
		t.Fatalf("expired decision should resurface the finding with a note: %+v", r.Findings)
	}
}

// A scan that has just started has no hosts or findings. The JSON must say [] and
// not null, or the UI crashes on rep.findings.filter.
func TestEmptyScanReportHasEmptyArraysNotNull(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "e.db"))
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(db)
	defer st.Close()
	ctx := context.Background()
	id, _ := st.CreateScan(ctx, "new", "basic", []string{"10.0.0.1"}, map[string]any{})
	r, err := Build(ctx, st, id, "normal")
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := WriteJSON(&b, r); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"findings": []`, `"hosts": []`} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("want %s in the JSON of an empty scan:\n%s", want, b.String())
		}
	}
	if strings.Contains(b.String(), `": null`) {
		t.Errorf("a null in the empty-scan report will break array handling in clients:\n%s", b.String())
	}
}

func TestNetworkAndPackageFindingsForOneCVEAreOneItem(t *testing.T) {
	st, id := seed(t) // seed already holds a nuclei finding for CVE-2021-1 on 10.0.0.5:443
	ctx := context.Background()
	st.RecordFinding(ctx, id, model.Finding{Fingerprint: "pkg", Address: "10.0.0.5", Title: "CVE-2021-1: nginx 1.16.0", Family: "Outdated package",
		Severity: "critical", CVEs: []string{"CVE-2021-1"}, Confidence: model.ConfConfirmed, Detection: "version", Engine: "audit", EngineRef: "osv:x",
		Product: "nginx", Version: "1.16.0"})
	before, _ := Build(ctx, st, id, "normal")
	var pkg *Finding
	crit := 0
	for i, f := range before.Findings {
		if f.Family == "Outdated package" {
			pkg = &before.Findings[i]
		}
		if f.Severity == "critical" {
			crit++
		}
	}
	if pkg == nil || len(pkg.AlsoSeen) != 1 || pkg.AlsoSeen[0].Port != 443 {
		t.Fatalf("package finding must carry the folded port finding: %+v", before.Findings)
	}
	if crit != 1 || before.Summary.FindingsBySev["critical"] != 1 {
		t.Fatalf("one vulnerability must count once: list=%d summary=%d", crit, before.Summary.FindingsBySev["critical"])
	}
	if len(pkg.CVEs) != 1 {
		t.Fatalf("CVE list must not change: %v", pkg.CVEs)
	}
	var md bytes.Buffer
	WriteMarkdown(&md, before)
	if !strings.Contains(md.String(), "Also reachable on port 443/tcp") {
		t.Error("markdown must show the folded finding")
	}
	// Triaging the network-side finding keeps the package finding, with nothing folded in.
	var netID int64
	all, _ := st.ListFindings(ctx, id, "")
	for _, f := range all {
		if f.Port == 443 && len(f.CVEs) > 0 {
			netID = f.ID
		}
	}
	if err := st.SetTriage(ctx, netID, "false_positive", "test", nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	after, _ := Build(ctx, st, id, "normal")
	var pkgAfter *Finding
	for i, f := range after.Findings {
		if f.Family == "Outdated package" {
			pkgAfter = &after.Findings[i]
		}
	}
	if pkgAfter == nil || len(pkgAfter.AlsoSeen) != 0 || len(after.Triaged) != 1 {
		t.Fatalf("a triaged network finding must stay triaged and not be folded: %+v triaged=%d", pkgAfter, len(after.Triaged))
	}
}

func TestFindingsCarryTheWeaknessClassOfTheirCVEs(t *testing.T) {
	st, id := seed(t) // finding "a" has CVE-2021-1
	ctx := context.Background()
	if err := st.UpsertCVEs(ctx, []store.CVERecord{{ID: "CVE-2021-1", CWE: "CWE-787", Status: "Analyzed"}}, nil); err != nil {
		t.Fatal(err)
	}
	r, err := Build(ctx, st, id, "normal")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range r.Findings {
		if len(f.CVEs) > 0 {
			got = f.CWEs
		}
	}
	if len(got) != 1 || got[0] != "CWE-787" {
		t.Fatalf("cwe_ids = %v", got)
	}
	var md bytes.Buffer
	WriteMarkdown(&md, r)
	if !strings.Contains(md.String(), "Weakness (CWE):** CWE-787") {
		t.Error("markdown must show the CWE")
	}
	for _, f := range r.Findings {
		if len(f.CVEs) == 0 && len(f.CWEs) != 0 {
			t.Errorf("a finding without CVEs must not invent a CWE: %+v", f)
		}
	}
}

func TestCheckDeclaredCWEWithoutACVEReachesTheReport(t *testing.T) {
	st, id := seed(t)
	ctx := context.Background()
	if err := st.RecordFinding(ctx, id, model.Finding{Fingerprint: "m", Address: "10.0.0.5", Port: 6379, Proto: "tcp", Title: "Redis without authentication",
		Severity: "high", Confidence: model.ConfConfirmed, Engine: "native", EngineRef: "redis-unauth", CWEs: []string{"cwe-306", "CWE-306"}}); err != nil {
		t.Fatal(err)
	}
	r, _ := Build(ctx, st, id, "normal")
	for _, f := range r.Findings {
		if f.Title == "Redis without authentication" {
			if len(f.CWEs) != 1 || f.CWEs[0] != "CWE-306" {
				t.Fatalf("declared cwe must be stored upper-case and distinct: %v", f.CWEs)
			}
			return
		}
	}
	t.Fatal("finding missing")
}

func TestReportWarnsWhenFeedsWereStaleAtScanStart(t *testing.T) {
	st, id := seed(t)
	ctx := context.Background()
	old := time.Now().Add(-10 * 24 * time.Hour).UTC().Format(time.RFC3339)
	st.SetFeed(ctx, store.FeedInfo{Name: "kev", FetchedAt: old, Count: 1})
	st.SetFeed(ctx, store.FeedInfo{Name: "nvd", FetchedAt: time.Now().UTC().Format(time.RFC3339), Count: 1})
	if err := st.SnapshotFeeds(ctx, id); err != nil {
		t.Fatal(err)
	}
	r, err := Build(ctx, st, id, "normal")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.DataWarnings) != 1 || r.DataWarnings[0].Feed != "kev" {
		t.Fatalf("warnings=%+v", r.DataWarnings)
	}
	var md, html bytes.Buffer
	WriteMarkdown(&md, r)
	WriteHTML(&html, r)
	if !strings.Contains(md.String(), "Data warning") || !strings.Contains(html.String(), "Data warning") {
		t.Fatal("warning missing from markdown or html")
	}
	// The snapshot is frozen: refreshing the feed afterwards must not rewrite history.
	st.SetFeed(ctx, store.FeedInfo{Name: "kev", FetchedAt: time.Now().UTC().Format(time.RFC3339), Count: 2})
	if r2, _ := Build(ctx, st, id, "normal"); len(r2.DataWarnings) != 1 {
		t.Fatal("snapshot must not change after the feed is updated")
	}
}

func TestReportWithoutSnapshotMakesNoFreshnessClaim(t *testing.T) {
	st, id := seed(t)
	r, _ := Build(context.Background(), st, id, "normal")
	if len(r.DataWarnings) != 0 {
		t.Fatalf("old scans have no snapshot, got %+v", r.DataWarnings)
	}
}

func TestReportListsDataSourcesWithVersions(t *testing.T) {
	st, id := seed(t)
	ctx := context.Background()
	now := time.Now().UTC().Format(time.RFC3339)
	st.SetFeed(ctx, store.FeedInfo{Name: "kev", Version: "2026.11.30", FetchedAt: now, Count: 5})
	st.SetFeed(ctx, store.FeedInfo{Name: "nuclei-templates", Version: "2026-11-30+abc123def456", FetchedAt: now, Count: 14000})
	st.SetFeed(ctx, store.FeedInfo{Name: "apple:26.7.3", Version: "2026-11-09", FetchedAt: now, Count: 8})
	if err := st.SnapshotFeeds(ctx, id); err != nil {
		t.Fatal(err)
	}
	r, _ := Build(ctx, st, id, "normal")
	var md, html bytes.Buffer
	WriteMarkdown(&md, r)
	WriteHTML(&html, r)
	for name, out := range map[string]string{"md": md.String(), "html": html.String()} {
		if !strings.Contains(out, "nuclei-templates 2026-11-30") || !strings.Contains(out, "abc123def456") || !strings.Contains(out, "kev 2026.11.30") {
			t.Errorf("%s: data sources missing", name)
		}
		if strings.Contains(out, "apple:26.7.3") {
			t.Errorf("%s: per-release sub-feed leaked into the report", name)
		}
	}
}
