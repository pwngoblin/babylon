package native

import (
	"encoding/json"
	"fmt"
	"strings"

	"babylon/internal/store"
)

// tlsHostname reports a certificate that does not name the host it was reached by. Only the name the user gave as
// the target counts: reverse-DNS names rarely appear on certificates and would make every internal host a finding.
// It reads the certificate Nmap's ssl-cert recorded, so it sends nothing.
var tlsHostname = Check{
	ID: "tls-hostname", Name: "TLS certificate host name", Family: "Misconfiguration",
	Needs: func(e *Env) string {
		if scanName(e) == "" {
			return "host was scanned by address, not by name"
		}
		for _, t := range e.TLS {
			if t.Subject != "" || len(t.SANs) > 0 {
				return ""
			}
		}
		return "no certificate recorded"
	},
	Run: func(e *Env) []Finding {
		name := scanName(e)
		var out []Finding
		for _, t := range e.TLS {
			if t.Subject == "" && len(t.SANs) == 0 {
				continue
			}
			if f, ok := hostnameFinding(t, name); ok {
				out = append(out, f)
			}
		}
		return out
	},
}

func scanName(e *Env) string {
	var s string
	if raw, ok := e.KB[store.KeyScanName]; ok {
		_ = json.Unmarshal(raw, &s)
	}
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

func hostnameFinding(t store.TLSRow, host string) (Finding, bool) {
	names := certNames(t)
	for _, n := range names {
		if hostMatches(n, host) {
			return Finding{}, false
		}
	}
	shown := strings.Join(names, ", ")
	if shown == "" {
		shown = "(none)"
	}
	return Finding{
		Port: t.Port, Proto: t.Proto, Key: "wrong-hostname", Severity: "medium",
		Title:    "TLS Certificate Does Not Match the Host Name",
		Synopsis: "The certificate presented on this port is not valid for the name the host was scanned by.",
		Description: "Clients connecting by this name will reject the certificate or warn their users. Users who learn to click " +
			"through such warnings cannot tell an attacker's certificate from this one.",
		Remediation: fmt.Sprintf("Install a certificate whose subject alternative names include %q, or reach the service by a name the certificate covers.", host),
		Evidence:    fmt.Sprintf("scanned as %s; the certificate names: %s", host, shown),
	}, true
}

// certNames is what a client checks: the DNS subject alternative names, or the common name when there are none.
func certNames(t store.TLSRow) []string {
	if len(t.SANs) > 0 {
		return t.SANs
	}
	for _, part := range strings.Split(t.Subject, ", ") {
		if cn, ok := strings.CutPrefix(part, "commonName="); ok {
			return []string{cn}
		}
	}
	return nil
}

// hostMatches applies the usual rule: case-insensitive, and a "*" only as the whole leftmost label, standing for one
// label ("*.example.com" covers "a.example.com", not "example.com" or "a.b.example.com").
func hostMatches(pattern, host string) bool {
	p := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(pattern)), ".")
	if p == host {
		return true
	}
	rest, ok := strings.CutPrefix(p, "*.")
	if !ok || !strings.Contains(rest, ".") {
		return false
	}
	label, tail, ok := strings.Cut(host, ".")
	return ok && label != "" && tail == rest
}
