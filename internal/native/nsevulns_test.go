package native

import (
	"encoding/json"
	"strings"
	"testing"

	"babylon/internal/store"
)

// Output as Nmap's vulns library writes it into the XML output attribute (the @output examples of the scripts).
const heartbleedOut = `
  VULNERABLE:
  The Heartbleed Bug is a serious vulnerability in the popular OpenSSL cryptographic software library. It allows for stealing information intended to be protected by SSL/TLS encryption.
    State: VULNERABLE
    Risk factor: High
      OpenSSL versions 1.0.1 and 1.0.2-beta releases (including 1.0.1f and 1.0.2-beta1) of OpenSSL are affected by the Heartbleed bug.

    References:
      https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2014-0160
      http://www.openssl.org/news/secadv_20140407.txt `

const ms15034Out = `
  VULNERABLE:
  Remote Code Execution in HTTP.sys (MS15-034)
    State: VULNERABLE
    IDs:  CVE:CVE-2015-1635
      A remote code execution vulnerability exists in the HTTP protocol stack (HTTP.sys)
    Disclosure date: 2015-04-14
    References:
      https://technet.microsoft.com/en-us/library/security/ms15-034.aspx`

const wordpressOut = `
  VULNERABLE:
  Content Injection Vulnerability in Wordpress REST API
    State: VULNERABLE (Exploitable)
    IDs:  CVE:CVE-2017-1001000
      The REST API in Wordpress 4.7.0 and 4.7.1 has an injection vulnerability`

func nseEnv(hits map[int]map[string]string) *Env {
	e := &Env{Address: "10.0.0.7", KB: map[string]json.RawMessage{}}
	for port, scripts := range hits {
		e.Services = append(e.Services, store.ServiceInfo{Address: "10.0.0.7", Port: port, Proto: "tcp"})
		for s, out := range scripts {
			raw, _ := json.Marshal(out)
			e.KB[store.ScriptKey(port, "tcp", s)] = raw
		}
	}
	return e
}

func TestNSEVulnVerdicts(t *testing.T) {
	e := nseEnv(map[int]map[string]string{
		443: {"ssl-heartbleed": heartbleedOut, "ssl-ccs-injection": "\n  NOT VULNERABLE:\n  SSL/TLS MITM vulnerability (CCS Injection)\n    State: NOT VULNERABLE\n"},
		80:  {"http-vuln-cve2015-1635": ms15034Out, "http-vuln-cve2017-1001000": wordpressOut},
		// A script Babylon does not list: never reported, however it reads (http-vuln-cve2011-3192 flags nginx).
		8080: {"http-vuln-cve2011-3192": "\n  VULNERABLE:\n  Apache byterange filter DoS\n    State: VULNERABLE\n"},
	})
	if why := nseVulnCheck.Needs(e); why != "" {
		t.Fatalf("needs: %s", why)
	}
	got := map[string]Finding{}
	for _, f := range nseVulnCheck.Run(e) {
		got[f.Key] = f
	}
	if len(got) != 3 {
		t.Fatalf("want heartbleed, ms15-034 and wordpress; got %+v", got)
	}
	hb := got["ssl-heartbleed"]
	if hb.Port != 443 || hb.Severity != "high" || strings.Join(hb.CVEs, ",") != "CVE-2014-0160" || hb.Confidence != "confirmed" ||
		hb.Detection != "behaviour" || !strings.Contains(hb.Evidence, "State: VULNERABLE") {
		t.Errorf("heartbleed: %+v", hb)
	}
	if ms := got["http-vuln-cve2015-1635"]; ms.Severity != "critical" || ms.Port != 80 || strings.Join(ms.CVEs, ",") != "CVE-2015-1635" {
		t.Errorf("ms15-034: %+v", ms)
	}
	if wp := got["http-vuln-cve2017-1001000"]; wp.Detection != "version" || wp.Confidence != "firm" {
		t.Errorf("wordpress is decided from the version: %+v", wp)
	}
}

func TestNSEVerdictStates(t *testing.T) {
	cases := []struct {
		out             string
		vuln, tentative bool
	}{
		{"    State: VULNERABLE\n", true, false},
		{"    State: VULNERABLE (Exploitable)\n", true, false},
		{"    State: LIKELY VULNERABLE\n", true, true},
		{"    State: LIKELY VULNERABLE\n    State: VULNERABLE\n", true, false},
		{"    State: NOT VULNERABLE\n", false, false},
		{"    State: UNKNOWN (unable to test)\n", false, false},
		{"ERROR: Script execution failed (use -d to debug)", false, false},
		{"No reply from server (TIMEOUT)", false, false}, // ssl-ccs-injection on the lab Redis TLS port
	}
	for _, c := range cases {
		v, l := nseVerdict(c.out)
		if v != c.vuln || l != c.tentative {
			t.Errorf("%q: vulnerable=%v likely=%v", c.out, v, l)
		}
	}
	e := nseEnv(map[int]map[string]string{5900: {"realvnc-auth-bypass": "\n  LIKELY VULNERABLE:\n  RealVNC 4.1.0 - 4.1.1 Authentication Bypass\n    State: LIKELY VULNERABLE\n"}})
	if got := nseVulnCheck.Run(e); len(got) != 1 || got[0].Confidence != "tentative" {
		t.Errorf("likely verdict must be tentative: %+v", got)
	}
}

func TestNSEVulnNeedsAListedScript(t *testing.T) {
	if why := nseVulnCheck.Needs(nseEnv(map[int]map[string]string{80: {"http-title": "Welcome"}})); why == "" {
		t.Error("no listed script ran: the check must not run")
	}
}
