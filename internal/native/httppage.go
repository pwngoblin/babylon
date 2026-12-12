package native

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"babylon/internal/policy"
	"babylon/internal/store"
)

// httpPage reads each web service's entry page once (GET /, following up to three redirects that stay on the same
// host and port) and reports what Nessus reports from it: a page any site can frame (clickjacking), and a password
// field served over plain HTTP, and an outdated jQuery the page loads (jquery.go). One request per redirect step, plus
// at most one for an unversioned same-service jquery.js; no form is submitted.
var httpPage = Check{
	ID: "http-page", Name: "Web entry page: framing, cleartext password forms, outdated jQuery", Family: "Web Servers", Safety: policy.SafetyProbe,
	Needs: func(e *Env) string {
		if len(webServices(e)) == 0 {
			return "no HTTP service"
		}
		return ""
	},
	Run: func(e *Env) []Finding {
		var out []Finding
		for _, s := range webServices(e) {
			scheme := "http"
			if s.Tunnel == "ssl" || strings.Contains(strings.ToLower(s.Name), "https") {
				scheme = "https"
			}
			pg, ok := fetchEntryPage(scheme, e.Address, s.Port)
			if !ok {
				continue
			}
			out = append(out, pageFindings(s.Port, pg)...)
			if pg.status == 200 && isHTML(pg) {
				v, src := jqueryVersion(pg.body)
				if v == "" {
					if u := jqueryFile(pg.url, pg.body); u != "" {
						if bv, ok := fetchJQueryBanner(u); ok {
							v, src = bv, "banner of "+u
						}
					}
				}
				if v != "" {
					if f := jqueryFinding(s.Port, v, src); f != nil {
						out = append(out, *f)
					}
				}
			}
		}
		return out
	},
}

type entryPage struct {
	url    string
	status int
	header http.Header
	body   string
}

func webServices(e *Env) []store.ServiceInfo {
	var out []store.ServiceInfo
	for _, s := range e.Services {
		if s.Proto == "tcp" && strings.Contains(strings.ToLower(s.Name), "http") {
			out = append(out, s)
		}
	}
	return out
}

func fetchEntryPage(scheme, host string, port int) (entryPage, bool) {
	base := scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port))
	u := base + "/"
	for range 4 {
		resp, err := probeClient.Get(u)
		if err != nil {
			return entryPage{}, false
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<18))
		resp.Body.Close()
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			next, err := url.Parse(resp.Header.Get("Location"))
			if err != nil {
				return entryPage{}, false
			}
			ref, _ := url.Parse(u)
			abs := ref.ResolveReference(next)
			if abs.Scheme != scheme || abs.Host != ref.Host { // only the same service: never another host or port
				return entryPage{}, false
			}
			u = abs.String()
			continue
		}
		return entryPage{url: u, status: resp.StatusCode, header: resp.Header, body: string(b)}, true
	}
	return entryPage{}, false
}

var (
	passwordInput  = regexp.MustCompile(`(?is)<input\b[^>]*\btype\s*=\s*["']?password\b`)
	formTag        = regexp.MustCompile(`(?is)<form\b[^>]*>`)
	formActionHTTP = regexp.MustCompile(`(?is)\baction\s*=\s*["']?https://`)
	frameAncestors = regexp.MustCompile(`(?i)(^|;)\s*frame-ancestors\s`)
)

func isHTML(pg entryPage) bool {
	ct := strings.ToLower(pg.header.Get("Content-Type"))
	if ct != "" {
		return strings.Contains(ct, "text/html") || strings.Contains(ct, "xhtml")
	}
	return strings.Contains(strings.ToLower(snippet(pg.body, 512)), "<html")
}

func pageFindings(port int, pg entryPage) []Finding {
	if pg.status != 200 || !isHTML(pg) {
		return nil
	}
	var out []Finding
	xfo := strings.ToLower(strings.TrimSpace(pg.header.Get("X-Frame-Options")))
	csp := strings.Join(pg.header.Values("Content-Security-Policy"), ";")
	if (xfo != "deny" && xfo != "sameorigin") && !frameAncestors.MatchString(csp) {
		got := "no X-Frame-Options and no Content-Security-Policy frame-ancestors"
		if xfo != "" {
			got = fmt.Sprintf("X-Frame-Options %q (not DENY or SAMEORIGIN) and no frame-ancestors", xfo)
		}
		out = append(out, Finding{Port: port, Proto: "tcp", Key: "clickjacking", Severity: "medium", Confidence: "firm",
			Title:    "Web Page Can Be Framed by Other Sites (Clickjacking)",
			Synopsis: "The page does not tell browsers to refuse being shown inside another site's frame.",
			Description: "A hostile page can load this one in an invisible frame and trick a signed-in user into clicking its " +
				"buttons (clickjacking).",
			Remediation: "Send `Content-Security-Policy: frame-ancestors 'self'` (or 'none'), and `X-Frame-Options: SAMEORIGIN` for older browsers.",
			Evidence:    fmt.Sprintf("GET %s -> 200 text/html, %s", pg.url, got)})
	}
	if strings.HasPrefix(pg.url, "http://") && passwordInput.MatchString(pg.body) {
		secure := false
		if f := formTag.FindString(pg.body); f != "" && formActionHTTP.MatchString(f) {
			secure = true // the form posts to HTTPS, so the password itself does not cross in clear
		}
		if !secure {
			out = append(out, Finding{Port: port, Proto: "tcp", Key: "cleartext-credentials", Severity: "low",
				Title:    "Web Server Transmits Cleartext Credentials",
				Synopsis: "A login form on this page is served and submitted over plain HTTP.",
				Description: "Passwords typed into this form cross the network unencrypted and can be read by anyone on the path " +
					"between the user and the server.",
				Remediation: "Serve the site over HTTPS only and redirect plain HTTP to it.",
				Evidence:    fmt.Sprintf("GET %s -> 200, page contains a password field: %s", pg.url, snippet(passwordInput.FindString(pg.body), 160))})
		}
	}
	return out
}
