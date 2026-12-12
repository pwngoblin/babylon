package native

import (
	"strings"
	"testing"
)

func TestHTTPCookieFlags(t *testing.T) {
	// The script's documented example: a session cookie missing Secure on /, one missing both on /admin/.
	doc := "\n  /: \n    PHPSESSID: \n      secure flag not set and HTTPS in use\n  /admin/: \n    session_id: \n      secure flag not set and HTTPS in use\n      httponly flag not set\n" +
		"  /mail/: \n    ASPSESSIONIDASDF: \n      httponly flag not set\n    ASP.NET_SessionId: \n      secure flag not set and HTTPS in use"
	got := map[string]Finding{}
	for _, f := range httpCookieFlags.Run(nseEnv(map[int]map[string]string{443: {"http-cookie-flags": doc}})) {
		got[f.Key] = f
	}
	if len(got) != 2 {
		t.Fatalf("want httponly and secure findings, got %+v", got)
	}
	if ev := got["httponly"].Evidence; !strings.Contains(ev, "session_id (set by /admin/)") || !strings.Contains(ev, "ASPSESSIONIDASDF (set by /mail/)") || strings.Contains(ev, "PHPSESSID") {
		t.Errorf("httponly evidence: %q", ev)
	}
	if ev := got["secure"].Evidence; strings.Count(ev, "(set by") != 3 {
		t.Errorf("secure evidence: %q", ev)
	}
	// Real output from the lab's DVWA (plain HTTP, so only HttpOnly is checked).
	dvwa := "\n  /: \n    PHPSESSID: \n      httponly flag not set"
	f := httpCookieFlags.Run(nseEnv(map[int]map[string]string{18083: {"http-cookie-flags": dvwa}}))
	if len(f) != 1 || f[0].Key != "httponly" || f[0].Port != 18083 || f[0].Severity != "low" {
		t.Errorf("dvwa: %+v", f)
	}
}

func TestHTTPInternalIP(t *testing.T) {
	// Real output from the lab's Solr (a container address behind Docker's port mapping).
	e := nseEnv(map[int]map[string]string{8983: {"http-internal-ip-disclosure": "\n  Internal IP Leaked: 172.19.0.10"}})
	e.Address = "127.0.0.1"
	got := httpInternalIP.Run(e)
	if len(got) != 1 || got[0].Port != 8983 || !strings.Contains(got[0].Evidence, "172.19.0.10") {
		t.Fatalf("got %+v", got)
	}
	// The scanned address itself is not a disclosure.
	e.Address = "172.19.0.10"
	if got := httpInternalIP.Run(e); len(got) != 0 {
		t.Errorf("own address reported: %+v", got)
	}
}
