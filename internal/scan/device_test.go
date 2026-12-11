package scan

import (
	"context"
	"runtime"
	"strings"
	"testing"
	"time"

	"babylon/internal/engines/nmap"
	"babylon/internal/orchestrator"
	"babylon/internal/policy"
	"babylon/internal/store"
)

// A host identified as a printer gets the read-only Device Type finding, but no active probe, unless the scan opts in.
func TestIdentifiedPrinterIsNotProbed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows: fake nmap is a shell script")
	}
	fakeNmap(t, "../../testdata/nmap/printer.xml", "ok")
	st, id, _ := setup(t, policy.TemplateFullUnauth)
	res, err := policy.Resolve(policy.TemplateFullUnauth, policy.Flags{AllowActive: true})
	if err != nil {
		t.Fatal(err)
	}
	o, err := orchestrator.New(st, Stages(res, st, Options{Privilege: nmap.PrivRoot}), orchestrator.Config{
		Classes: map[string]int{ClassNmap: 2, ClassNative: 2, ClassNuclei: 1}, DataDir: t.TempDir(), BackoffBase: time.Millisecond, MaxAttempts: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.Run(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	runs, _ := st.ListCheckRuns(context.Background(), id)
	probes, skipped := 0, 0
	for _, r := range runs {
		if r.CheckID == "device-type" && r.State != "ran" {
			t.Errorf("device-type: %s %s", r.State, r.Reason)
		}
		if strings.Contains(r.Reason, "looks like a printer") {
			skipped++
		}
		if r.CheckID == "http-trace-probe" || r.CheckID == "ike-aggressive-psk" || r.CheckID == "ipmi-cipher-zero" {
			probes++
			if r.State == "ran" {
				t.Errorf("%s ran against a printer", r.CheckID)
			}
		}
	}
	if skipped == 0 {
		t.Fatalf("no check was skipped as a printer: %+v", runs)
	}
	rows, _ := st.ListFindings(context.Background(), id, "")
	found := false
	for _, f := range rows {
		found = found || f.Title == "Device Type: printer"
	}
	if !found {
		t.Errorf("no Device Type finding: %+v", rows)
	}
	_ = store.ScanCompleted
}

func TestNucleiSkipsIdentifiedPrinterUnlessOptedIn(t *testing.T) {
	st, id, _ := setup(t, policy.TemplateFullUnauth)
	ctx := context.Background()
	svcs := []store.ServiceInfo{
		{AssetID: 1, Address: "10.0.0.5", Port: 80, Proto: "tcp", Name: "http", Product: "HP LaserJet http config"},
		{AssetID: 2, Address: "10.0.0.6", Port: 80, Proto: "tcp", Name: "http", Product: "nginx"},
	}
	for _, fragile := range []bool{false, true} {
		res, _ := policy.Resolve(policy.TemplateFullUnauth, policy.Flags{ScanFragile: fragile})
		n := &nucleiRuntime{st: st, res: res}
		got := n.dropFragile(ctx, id, svcs)
		want := 1
		if fragile {
			want = 2
		}
		if len(got) != want || got[len(got)-1].Address != "10.0.0.6" {
			t.Errorf("ScanFragile=%v: kept %+v", fragile, got)
		}
	}
}
