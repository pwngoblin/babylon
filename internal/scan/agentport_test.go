package scan

import (
	"context"
	"strings"
	"testing"

	"babylon/internal/model"
	"babylon/internal/store"
)

// The Vulhub Jenkins (#154): Nmap names the web UI on 8080 "Jetty" and the agent listener on 50000 "Jenkins httpd
// 2.138"; Nuclei later reads Jenkins 2.138 on 8080. Each CVE must be reported once, on the web UI.
func jenkinsHost(t *testing.T, webVersion string) (*store.Store, int64) {
	t.Helper()
	st, id := cpeStore(t)
	ctx := context.Background()
	c := func(v float64) *float64 { return &v }
	if err := st.UpsertCVEs(ctx, []store.CVERecord{
		{ID: "CVE-2018-1000861", Description: "stapler", CVSS: c(9.8), Status: "Analyzed",
			Matches: []store.CPEMatch{{Vendor: "jenkins", Product: "jenkins", EndIncl: "2.153"}}},
		{ID: "CVE-2019-1003000", Description: "script security", CVSS: c(8.8), Status: "Analyzed",
			Matches: []store.CPEMatch{{Vendor: "jenkins", Product: "jenkins", EndExcl: "2.160"}}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	ingest(t, st, id, "10.0.0.5", "",
		model.Port{Number: 8080, Proto: "tcp", State: "open", Service: model.Service{Name: "http", Product: "Jetty", Version: "9.4.z-SNAPSHOT"}},
		model.Port{Number: 50000, Proto: "tcp", State: "open", Service: model.Service{Name: "http", Product: "Jenkins httpd", Version: "2.138",
			CPEs: []string{"cpe:/a:jenkins:jenkins:2.138"}}})
	all, _ := st.OpenServices(ctx, id)
	if err := matchHost(ctx, st, id, "10.0.0.5", all); err != nil { // main stage: only the agent port is known
		t.Fatal(err)
	}
	if webVersion != "" {
		aid, _ := st.AssetID(ctx, "10.0.0.5")
		if err := st.MergeKBList(ctx, id, aid, webCPEKey("10.0.0.5:8080"), []string{"cpe:2.3:a:jenkins:jenkins:" + webVersion + ":*:*:*:*:*:*:*"}, "nuclei"); err != nil {
			t.Fatal(err)
		}
		stage := cpeMatchWebStage(st)
		jobs, _ := stage.Plan(ctx, store.Scan{ID: id})
		if err := stage.Handle(ctx, store.Job{ScanID: id, Targets: jobs[0].Targets}); err != nil {
			t.Fatal(err)
		}
	}
	return st, id
}

func byPort(t *testing.T, st *store.Store, id int64) map[int][]store.FindingRow {
	t.Helper()
	rows, err := st.ListFindings(context.Background(), id, "")
	if err != nil {
		t.Fatal(err)
	}
	out := map[int][]store.FindingRow{}
	for _, r := range rows {
		out[r.Port] = append(out[r.Port], r)
	}
	return out
}

func TestJenkinsAgentPortCVEsAreReportedOnceOnTheWebUI(t *testing.T) {
	st, id := jenkinsHost(t, "2.138")
	p := byPort(t, st, id)
	if len(p[8080]) != 2 {
		t.Fatalf("both CVEs on the web UI: %+v", p[8080])
	}
	if len(p[50000]) != 1 || len(p[50000][0].CVEs) != 0 || p[50000][0].Severity != "info" ||
		!strings.Contains(p[50000][0].Title, "agent listener") || !strings.Contains(p[50000][0].Description, "port 8080") {
		t.Fatalf("the agent port keeps one info finding pointing at 8080: %+v", p[50000])
	}
	// running the web stage again (resumed scan) changes nothing
	stage := cpeMatchWebStage(st)
	jobs, _ := stage.Plan(context.Background(), store.Scan{ID: id})
	_ = stage.Handle(context.Background(), store.Job{ScanID: id, Targets: jobs[0].Targets})
	if q := byPort(t, st, id); len(q[8080]) != 2 || len(q[50000]) != 1 {
		t.Fatalf("not idempotent: %+v", q)
	}
}

func TestJenkinsAgentPortKeepsItsCVEsWhenTheWebUIWasNotSeen(t *testing.T) {
	st, id := jenkinsHost(t, "") // web UI firewalled or not identified
	if p := byPort(t, st, id); len(p[50000]) != 2 || len(p[8080]) != 0 {
		t.Fatalf("the agent port is the only evidence and must keep its CVEs: %+v", p)
	}
	st, id = jenkinsHost(t, "2.150") // a different Jenkins on 8080: not the same server
	if p := byPort(t, st, id); len(p[50000]) != 2 {
		t.Fatalf("a different version on the web port must not fold the agent port: %+v", p[50000])
	}
}
