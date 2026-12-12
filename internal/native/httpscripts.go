package native

import (
	"net"
	"regexp"
	"sort"
	"strings"
)

// Findings read from two of Nmap's default web scripts, which already run in every NSE-enabled scan: nothing extra is
// sent. http-cookie-flags looks only at session cookies (PHPSESSID, JSESSIONID, ASP.NET_SessionId and similar names)
// set by / and paths http-enum found; http-internal-ip-disclosure sends one HTTP/1.0 request without a Host header.

// cookieIssues parses http-cookie-flags output into "path cookie" lists per issue (httponly, secure).
func cookieIssues(out string) (httpOnly, secure []string) {
	var path, cookie string
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		switch {
		case indent <= 2 && strings.HasSuffix(trimmed, ":"):
			path, cookie = strings.TrimSuffix(trimmed, ":"), ""
		case indent <= 4 && strings.HasSuffix(trimmed, ":"):
			cookie = strings.TrimSuffix(trimmed, ":")
		case cookie != "":
			where := cookie + " (set by " + path + ")"
			switch {
			case strings.HasPrefix(trimmed, "httponly flag not set"):
				httpOnly = appendOnce(httpOnly, where)
			case strings.HasPrefix(trimmed, "secure flag not set"):
				secure = appendOnce(secure, where)
			}
		}
	}
	sort.Strings(httpOnly)
	sort.Strings(secure)
	return httpOnly, secure
}

func appendOnce(list []string, s string) []string {
	if contains(list, s) {
		return list
	}
	return append(list, s)
}

var httpCookieFlags = Check{
	ID: "http-cookie-flags", Name: "Session cookies without HttpOnly or Secure", Family: "Web Servers",
	Needs: scriptNeeds("http-cookie-flags"),
	Run: func(e *Env) []Finding {
		var out []Finding
		for _, h := range e.ScriptAnywhere("http-cookie-flags") {
			httpOnly, secure := cookieIssues(h.Output)
			if len(httpOnly) > 0 {
				out = append(out, Finding{Port: h.Service.Port, Proto: h.Service.Proto, Key: "httponly", Severity: "low",
					Title:       "Web Application Session Cookies Not Marked HttpOnly",
					Synopsis:    "The web application sets session cookies that scripts in the page can read.",
					Description: "Without the HttpOnly attribute, any script running in the page, including one injected through a cross-site scripting flaw, can read the session cookie and hand the session to an attacker.",
					Remediation: "Set the HttpOnly attribute on session cookies (for PHP: session.cookie_httponly = 1; for Java servlets: <http-only>true</http-only> in web.xml).",
					Evidence:    "Session cookies without HttpOnly:\n" + strings.Join(httpOnly, "\n"), Confidence: "firm"})
			}
			if len(secure) > 0 {
				out = append(out, Finding{Port: h.Service.Port, Proto: h.Service.Proto, Key: "secure", Severity: "low",
					Title:       "Web Application Session Cookies Not Marked Secure",
					Synopsis:    "The HTTPS application sets session cookies that the browser will also send over plain HTTP.",
					Description: "A cookie without the Secure attribute is sent on any plain-HTTP request to the same host, for example one an attacker on the network provokes, which exposes the session in cleartext.",
					Remediation: "Set the Secure attribute on session cookies (for PHP: session.cookie_secure = 1; for Java servlets: <secure>true</secure> in web.xml), and send Strict-Transport-Security.",
					Evidence:    "Session cookies without Secure:\n" + strings.Join(secure, "\n"), Confidence: "firm"})
			}
		}
		return out
	},
}

var leakedIP = regexp.MustCompile(`Internal IP Leaked:\s*(\S+)`)

var httpInternalIP = Check{
	ID: "http-internal-ip", Name: "Web server discloses an internal IP address", Family: "Web Servers",
	Needs: scriptNeeds("http-internal-ip-disclosure"),
	Run: func(e *Env) []Finding {
		return perHit(e, "http-internal-ip-disclosure", func(h ScriptHit) *Finding {
			m := leakedIP.FindStringSubmatch(h.Output)
			if m == nil {
				return nil
			}
			ip := net.ParseIP(m[1])
			// The address Babylon scanned is not a disclosure: the server only repeated what the scanner already knew.
			if ip == nil || ip.Equal(net.ParseIP(e.Address)) {
				return nil
			}
			return &Finding{Key: "internal-ip", Severity: "low",
				Title:       "Web Server HTTP Header Internal IP Disclosure",
				Synopsis:    "The web server names a private IP address in its answer to a request without a Host header.",
				Description: "Asked over HTTP/1.0 without a Host header, the server built a redirect or header from its own internal address. That reveals addressing behind a load balancer, NAT or container network to anyone who can reach the service.",
				Remediation: "Configure the server name the server uses for self-referencing URLs (for IIS: set the alternateHostName; for Apache: ServerName with UseCanonicalName On; for Java servers: the proxy name), so it never falls back to its own address.",
				Evidence:    "Internal IP leaked: " + m[1], Confidence: "confirmed"}
		})
	},
}
