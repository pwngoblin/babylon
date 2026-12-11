package native

import (
	"encoding/json"
	"strings"
	"testing"

	"babylon/internal/store"
)

func devEnv(svcs ...store.ServiceInfo) *Env {
	for i := range svcs {
		if svcs[i].Proto == "" {
			svcs[i].Proto = "tcp"
		}
	}
	return &Env{Address: "10.0.0.9", Services: svcs, KB: map[string]json.RawMessage{}}
}

func withScript(e *Env, port int, id, out string) *Env {
	b, _ := json.Marshal(out)
	e.KB[store.ScriptKey(port, "tcp", id)] = b
	return e
}

func TestClassifyDevice(t *testing.T) {
	cases := []struct {
		name string
		env  *Env
		want string
	}{
		{"HP printer web server", devEnv(store.ServiceInfo{Port: 80, Product: "HP LaserJet M404 http config"}, store.ServiceInfo{Port: 9100, Name: "jetdirect"}), DevicePrinter},
		{"printer by title", withScript(devEnv(store.ServiceInfo{Port: 443, Name: "https"}), 443, "http-title", "Brother MFC-L2710DW series"), DevicePrinter},
		{"MikroTik", devEnv(store.ServiceInfo{Port: 22, Product: "MikroTik RouterOS sshd"}, store.ServiceInfo{Port: 8291}), DeviceRouter},
		{"FortiGate cert", &Env{TLS: []store.TLSRow{{Port: 443, Proto: "tcp", Subject: "CN=FortiGate, O=Fortinet"}}}, DeviceRouter},
		{"Hikvision", devEnv(store.ServiceInfo{Port: 80, Product: "Hikvision IP camera httpd"}), DeviceCamera},
		{"Synology", withScript(devEnv(store.ServiceInfo{Port: 5000}), 5000, "http-title", "Synology DiskStation"), DeviceNAS},
		{"ESXi", devEnv(store.ServiceInfo{Port: 902, Product: "VMware Authentication Daemon", Version: "1.10"}), DeviceHypervisor},
		{"iDRAC", withScript(devEnv(store.ServiceInfo{Port: 443}), 443, "http-title", "iDRAC9 - Login"), DeviceBMC},
		{"Modbus port", devEnv(store.ServiceInfo{Port: 502, Name: "mbap"}), DeviceICS},
		{"Siemens S7", devEnv(store.ServiceInfo{Port: 102, Name: "iso-tsap", Product: "Siemens S7 PLC"}), DeviceICS},
		// False-positive traps: ordinary servers stay unclassified.
		{"Linux web server", devEnv(store.ServiceInfo{Port: 22, Product: "OpenSSH", Version: "9.6p1"}, store.ServiceInfo{Port: 443, Product: "nginx"}), ""},
		{"CUPS on Linux", withScript(devEnv(store.ServiceInfo{Port: 631, Product: "CUPS", Version: "2.4"}), 631, "http-title", "Printers - CUPS 2.4.7"), ""},
		{"Quagga zebra", devEnv(store.ServiceInfo{Port: 2601, Product: "Quagga routing software", Banner: "Hello, this is Quagga (version 1.2.4). zebra"}), ""},
		{"node_exporter on 9100", devEnv(store.ServiceInfo{Port: 9100, Name: "jetdirect"}), ""},
		{"Usermin on 20000", devEnv(store.ServiceInfo{Port: 20000, Product: "MiniServ", Extra: "Webmin httpd"}), ""},
		{"UniFi controller on a server", devEnv(store.ServiceInfo{Port: 8443, Product: "UniFi Network Application"}), ""},
	}
	for _, c := range cases {
		got, ev := ClassifyDevice(c.env)
		if got != c.want {
			t.Errorf("%s: got %q want %q (evidence %v)", c.name, got, c.want, ev)
		}
		if got != "" && len(ev) == 0 {
			t.Errorf("%s: a class without evidence", c.name)
		}
	}
}

func TestDeviceTypeFindingAndFragile(t *testing.T) {
	e := devEnv(store.ServiceInfo{Port: 80, Product: "HP LaserJet http config"})
	got := deviceType.Run(e)
	if len(got) != 1 || got[0].Title != "Device Type: printer" || got[0].Severity != "info" || !strings.Contains(got[0].Evidence, "80/tcp service") {
		t.Fatalf("%+v", got)
	}
	if ok, why := DeviceFragile(e); !ok || !strings.Contains(why, "--scan-fragile-devices") {
		t.Errorf("printer must be fragile: %v %q", ok, why)
	}
	nas := withScript(devEnv(store.ServiceInfo{Port: 5000}), 5000, "http-title", "Synology DiskStation")
	if ok, _ := DeviceFragile(nas); ok {
		t.Error("a NAS is not fragile")
	}
	if deviceType.Needs(devEnv(store.ServiceInfo{Port: 22, Product: "OpenSSH"})) == "" {
		t.Error("a general-purpose host must not get a Device Type finding")
	}
	if deviceType.Safety.String() != "read-only" {
		t.Error("device-type must stay read-only")
	}
}
