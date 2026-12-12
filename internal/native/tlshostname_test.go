package native

import (
	"encoding/json"
	"testing"

	"babylon/internal/store"
)

func TestHostMatches(t *testing.T) {
	for _, c := range []struct {
		p, h string
		want bool
	}{
		{"www.example.com", "www.example.com", true},
		{"WWW.Example.com.", "www.example.com", true},
		{"*.example.com", "a.example.com", true},
		{"*.example.com", "example.com", false},
		{"*.example.com", "a.b.example.com", false},
		{"*.com", "example.com", false},
		{"other.example.com", "www.example.com", false},
	} {
		if got := hostMatches(c.p, c.h); got != c.want {
			t.Errorf("hostMatches(%q, %q) = %v", c.p, c.h, got)
		}
	}
}

func TestTLSHostname(t *testing.T) {
	kb := func(name string) map[string]json.RawMessage {
		b, _ := json.Marshal(name)
		return map[string]json.RawMessage{store.KeyScanName: b}
	}
	tls := []store.TLSRow{
		{Port: 443, Proto: "tcp", Subject: "commonName=intranet.lab, organizationName=Lab", SANs: []string{"intranet.lab", "*.intranet.lab"}},
		{Port: 8443, Proto: "tcp", Subject: "commonName=localhost"},
	}
	e := &Env{TLS: tls, KB: kb("Intranet.LAB")}
	if why := tlsHostname.Needs(e); why != "" {
		t.Fatal(why)
	}
	got := tlsHostname.Run(e)
	if len(got) != 1 || got[0].Port != 8443 || got[0].Key != "wrong-hostname" {
		t.Fatalf("%+v", got)
	}
	if why := tlsHostname.Needs(&Env{TLS: tls}); why == "" {
		t.Fatal("a host scanned by address has no name to judge against")
	}
}
