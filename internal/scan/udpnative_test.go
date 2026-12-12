package scan

import (
	"context"
	"testing"

	"babylon/internal/model"
	"babylon/internal/policy"
)

// A host whose only UDP port gave no reply (TFTP answers from a new source port, so nmap says open|filtered) must
// still get the native UDP probes, and a probe that gets an answer turns the port into an open service (#56).
func TestNativeUDPProbesReachHostsWithOnlyUnansweredUDP(t *testing.T) {
	st, id := cpeStore(t)
	ctx := context.Background()
	ingest(t, st, id, "10.0.0.9", "", model.Port{Number: 69, Proto: "udp", State: "open|filtered", Service: model.Service{Name: "tftp"}},
		model.Port{Number: 1900, Proto: "udp", State: "open|filtered"})
	ingest(t, st, id, "10.0.0.10", "", model.Port{Number: 22, Proto: "tcp", State: "open", Service: model.Service{Name: "ssh"}})
	res, err := policy.Resolve(policy.TemplateFullUnauth, policy.Flags{AllowActive: true})
	if err != nil {
		t.Fatal(err)
	}
	stage, err := nativeStage(st, res, "")
	if err != nil {
		t.Fatal(err)
	}
	sc, _ := st.GetScan(ctx, id)
	specs, err := stage.Plan(ctx, sc)
	if err != nil {
		t.Fatal(err)
	}
	hosts := map[string]bool{}
	for _, s := range specs {
		for _, h := range s.Targets {
			hosts[h] = true
		}
	}
	if !hosts["10.0.0.9"] || !hosts["10.0.0.10"] {
		t.Fatalf("native plan: %v", hosts)
	}

	aid, _ := st.AssetID(ctx, "10.0.0.9")
	if err := st.ConfirmUDPOpen(ctx, id, aid, 69, "tftp"); err != nil {
		t.Fatal(err)
	}
	if err := st.ConfirmUDPOpen(ctx, id, aid, 500, "isakmp"); err != nil { // not listed by nmap at all
		t.Fatal(err)
	}
	open, _ := st.OpenServices(ctx, id)
	got := map[int]string{}
	for _, s := range open {
		if s.Address == "10.0.0.9" {
			got[s.Port] = s.Name
		}
	}
	if len(got) != 2 || got[69] != "tftp" || got[500] != "isakmp" {
		t.Fatalf("open services after confirmation: %v (1900 must stay open|filtered)", got)
	}
}
