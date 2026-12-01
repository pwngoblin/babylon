package nmap

import (
	"bytes"
	"testing"

	"babylon/internal/model"
)

// Nmap's XML includes banners and script output taken from the scanned hosts, so a hostile host influences it.
func FuzzParseXML(f *testing.F) {
	f.Add([]byte(`<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.4"><cpe>cpe:/a:openbsd:openssh:8.4</cpe></service><script id="ssl-cert" output="x"><table key="subject"><elem key="commonName">a</elem></table></script></port></ports></host></nmaprun>`))
	f.Add([]byte(`<!DOCTYPE x [<!ENTITY a "b">]><nmaprun>&a;</nmaprun>`))
	f.Add([]byte(`<nmaprun><host><address addr="` + string(bytes.Repeat([]byte("A"), 5000)) + `"/></host></nmaprun>`))
	f.Fuzz(func(t *testing.T, b []byte) {
		Parse(bytes.NewReader(b), func(model.Host) error { return nil })
	})
}
