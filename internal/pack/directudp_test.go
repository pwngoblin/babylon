package pack

import (
	"testing"

	"babylon/internal/native"
	"babylon/internal/store"
)

// Without a UDP port scan (it needs privilege) a UDP probe check sends to its well-known ports directly; with one, it
// keeps to the ports the scan found. TCP and passive checks never get direct targets.
func TestUDPProbesGoDirectWhenNoUDPScanRan(t *testing.T) {
	defs, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]Def{}
	for _, d := range defs {
		byID[d.ID] = d
	}
	memc, chargenTCP := byID["BBL-UDP-0004"], byID["BBL-TCP-0003"]
	if memc.ID == "" || chargenTCP.ID == "" {
		t.Fatal("built-in checks missing")
	}
	unscanned := &native.Env{Address: "10.0.0.5", UDPUnscanned: true}
	got := memc.services(unscanned)
	if len(got) != 1 || got[0].Port != 11211 || got[0].Proto != "udp" || got[0].Address != "10.0.0.5" {
		t.Fatalf("direct targets = %+v", got)
	}
	if why := Compile(memc).Needs(unscanned); why != "" {
		t.Fatalf("must run without a UDP scan: %q", why)
	}
	if got := memc.services(&native.Env{Address: "10.0.0.5"}); len(got) != 0 {
		t.Fatalf("a UDP scan ran and found nothing: no probe, got %+v", got)
	}
	if got := chargenTCP.services(unscanned); len(got) != 0 {
		t.Fatalf("TCP checks never go direct: %+v", got)
	}
	scanned := &native.Env{Address: "10.0.0.5", UDPUnscanned: true, Services: []store.ServiceInfo{{Port: 11211, Proto: "udp", Name: "memcache"}}}
	if got := memc.services(scanned); len(got) != 1 || got[0].Name != "memcache" {
		t.Fatalf("a known service is used as is: %+v", got)
	}
}
