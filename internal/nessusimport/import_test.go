package nessusimport

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"babylon/internal/report"
	"babylon/internal/store"
)

func openStore(t testing.TB) *store.Store {
	t.Helper()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(db)
	t.Cleanup(func() { st.Close() })
	return st
}

const sample = `<?xml version="1.0"?>
<NessusClientData_v2><Policy><policyName>x</policyName></Policy>
<Report name="Q4 internal">
 <ReportHost name="web1.example.test">
  <HostProperties><tag name="host-ip">10.0.0.5</tag><tag name="host-fqdn">web1.example.test</tag></HostProperties>
  <ReportItem port="443" svc_name="www" protocol="tcp" severity="3" pluginID="12345" pluginName="Apache 2.4.49 path traversal" pluginFamily="Web Servers">
   <description>Path traversal in Apache.</description><synopsis>The server is affected.</synopsis><solution>Upgrade to 2.4.51.</solution>
   <cvss3_base_score>9.8</cvss3_base_score><cve>CVE-2021-41773</cve><cve>cve-2021-42013</cve>
   <plugin_output>Authorization: Bearer abcdefghijklmnop1234567890 seen in banner</plugin_output>
  </ReportItem>
  <ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="19506" pluginName="Nessus Scan Information" pluginFamily="Settings"></ReportItem>
  <ReportItem port="22" protocol="tcp" severity="1" pluginID="1" pluginName=""></ReportItem>
 </ReportHost>
</Report></NessusClientData_v2>`

func TestImportStoresAnImportedCompletedScan(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	res, err := Import(ctx, st, strings.NewReader(sample), "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Hosts != 1 || res.Findings != 2 { // the unnamed item is skipped
		t.Fatalf("%+v", res)
	}
	sm, err := st.GetScanSummary(ctx, res.ScanID)
	if err != nil {
		t.Fatal(err)
	}
	if sm.Status != store.ScanCompleted || sm.Template != "imported" || sm.Name != "Q4 internal" || sm.Targets[0] != "10.0.0.5" {
		t.Fatalf("%+v", sm)
	}
	rows, err := st.ListFindings(ctx, res.ScanID, "")
	if err != nil {
		t.Fatal(err)
	}
	var web *store.FindingRow
	for i := range rows {
		if rows[i].Port == 443 {
			web = &rows[i]
		}
	}
	if web == nil || web.Severity != "high" || web.Detection != "config" || web.Port != 443 || len(web.CVEs) != 2 || web.CVEs[1] != "CVE-2021-42013" || web.CVSS == nil || *web.CVSS != 9.8 {
		t.Fatalf("finding: %+v", web)
	}
	if strings.Contains(web.Evidence, "abcdefghijklmnop1234567890") {
		t.Errorf("secret in evidence was not redacted: %q", web.Evidence)
	}
	if len(web.Engines) != 1 || web.Engines[0] != "nessus-import" {
		t.Errorf("engines = %v", web.Engines)
	}
}

func TestImportRoundTripsOurOwnNessusExport(t *testing.T) {
	cvss := 7.5
	rep := &report.Report{Scan: report.ScanInfo{ID: 1, Name: "lab", Template: "basic"},
		Hosts: []report.Host{{Address: "10.0.0.9"}},
		Findings: []report.Finding{
			{Severity: "high", Confidence: "firm", Title: "Redis accessible without authentication", Host: "10.0.0.9", Port: 6379, Proto: "tcp", Family: "Misconfiguration", CVSS: &cvss, CVEs: []string{"CVE-2022-0543"}, Synopsis: "s", Description: "d", Remediation: "r"},
			{Severity: "low", Confidence: "confirmed", Title: "SSH weak algorithms", Host: "10.0.0.9", Port: 22, Proto: "tcp"},
		}}
	var buf bytes.Buffer
	if err := report.WriteNessus(&buf, rep); err != nil {
		t.Fatal(err)
	}
	st := openStore(t)
	res, err := Import(context.Background(), st, &buf, "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings != 2 || res.Hosts != 1 {
		t.Fatalf("%+v", res)
	}
	rows, _ := st.ListFindings(context.Background(), res.ScanID, "")
	got := map[string]string{}
	for _, r := range rows {
		got[r.Title] = r.Severity
	}
	if got["Redis accessible without authentication"] != "high" || got["SSH weak algorithms"] != "low" {
		t.Fatalf("round trip lost data: %v", got)
	}
}

func TestImportRejectsBadInput(t *testing.T) {
	st := openStore(t)
	for name, in := range map[string]string{
		"not xml":    "hello",
		"wrong root": `<?xml version="1.0"?><html/>`,
		"truncated":  `<NessusClientData_v2><Report name="x"><ReportHost name="h"><ReportItem port="1"`,
		"no hosts":   `<NessusClientData_v2><Report name="x"></Report></NessusClientData_v2>`,
		"entity":     `<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><NessusClientData_v2><Report name="&e;"><ReportHost name="h"></ReportHost></Report></NessusClientData_v2>`,
	} {
		if _, err := Import(context.Background(), st, strings.NewReader(in), ""); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzParseNessus(f *testing.F) {
	f.Add(sample)
	f.Add(`<NessusClientData_v2><Report><ReportHost name="a"><ReportItem port="-1" severity="99" pluginID="x"/></ReportHost></Report></NessusClientData_v2>`)
	f.Fuzz(func(t *testing.T, in string) {
		nf, err := decode(strings.NewReader(in))
		if err != nil {
			return
		}
		for _, h := range nf.Report.Hosts {
			for _, it := range h.Items {
				_, _ = finding(h.Name, it)
			}
		}
	})
}

func TestImportKeepsItemsThatShareACVE(t *testing.T) {
	in := `<NessusClientData_v2><Report name="r"><ReportHost name="10.0.0.1">
<ReportItem port="0" protocol="tcp" severity="2" pluginID="1" pluginName="CVE-2007-4559: python3 3.9.14"><cve>CVE-2007-4559</cve></ReportItem>
<ReportItem port="0" protocol="tcp" severity="2" pluginID="2" pluginName="CVE-2007-4559: python3-libs 3.9.14"><cve>CVE-2007-4559</cve></ReportItem>
</ReportHost></Report></NessusClientData_v2>`
	st := openStore(t)
	res, err := Import(context.Background(), st, strings.NewReader(in), "")
	if err != nil {
		t.Fatal(err)
	}
	rows, _ := st.ListFindings(context.Background(), res.ScanID, "")
	if len(rows) != 2 {
		t.Fatalf("two items sharing a CVE collapsed into %d finding(s)", len(rows))
	}
}
