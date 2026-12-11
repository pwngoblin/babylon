package native

import (
	"strings"
	"testing"

	"babylon/internal/store"
)

func TestPrinterRawPort(t *testing.T) {
	svc := func(port int, name, product string) store.ServiceInfo {
		return store.ServiceInfo{Port: port, Proto: "tcp", Name: name, Product: product}
	}
	cases := []struct {
		name string
		svcs []store.ServiceInfo
		want bool
	}{
		{"printer with IPP", []store.ServiceInfo{svc(9100, "jetdirect", ""), svc(631, "ipp", "")}, true},
		{"printer with LPD", []store.ServiceInfo{svc(9100, "jetdirect", ""), svc(515, "printer", "")}, true},
		{"printer web UI", []store.ServiceInfo{svc(9100, "jetdirect", ""), svc(80, "http", "HP LaserJet http config")}, true},
		{"node_exporter alone", []store.ServiceInfo{svc(9100, "jetdirect", ""), svc(22, "ssh", "OpenSSH")}, false},
		{"node_exporter identified", []store.ServiceInfo{svc(9100, "http", "Golang net/http server"), svc(515, "printer", "")}, false},
		{"Linux box with CUPS", []store.ServiceInfo{svc(9100, "jetdirect", ""), svc(631, "ipp", "CUPS 2.4")}, false},
		{"no raw port", []store.ServiceInfo{svc(631, "ipp", "")}, false},
	}
	for _, c := range cases {
		e := &Env{Address: "10.0.0.9", Services: c.svcs}
		applies := printerRawPort.Needs(e) == ""
		if applies != c.want {
			t.Errorf("%s: applies=%v want %v (%s)", c.name, applies, c.want, printerRawPort.Needs(e))
			continue
		}
		if applies {
			got := printerRawPort.Run(e)
			if len(got) != 1 || got[0].Port != 9100 || !strings.Contains(got[0].Evidence, "No data was sent") {
				t.Errorf("%s: %+v", c.name, got)
			}
		}
	}
	if printerRawPort.Safety.String() != "read-only" {
		t.Error("the printer check must stay read-only: it may never send to a print port")
	}
}
