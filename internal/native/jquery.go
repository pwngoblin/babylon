package native

import (
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"

	"babylon/internal/matcher"
)

// jQuery is the JavaScript library Nessus most often reports as outdated ("JQuery 1.2 < 3.5.0 Multiple XSS"). Its
// version is read from the entry page http-page already fetched: a versioned file name (jquery-1.12.4.min.js, a CDN
// path /jquery/1.12.4/jquery.min.js, WordPress's jquery.min.js?ver=3.7.1) or a jQuery banner inlined in the page. Only
// when the page loads an unversioned jquery(.min).js from the same service is that file fetched, once, for its banner.

// jqueryAdvisories are the jQuery core CVEs from NVD (fixed version, first affected version; "" = all before fix).
var jqueryAdvisories = []struct{ cve, introduced, fixed string }{
	{"CVE-2011-4969", "", "1.6.3"},       // XSS via location.hash selectors
	{"CVE-2012-6708", "", "1.9.0"},       // a selector string starting with text treated as HTML
	{"CVE-2015-9251", "", "3.0.0"},       // cross-domain text/javascript responses executed
	{"CVE-2019-11358", "", "3.4.0"},      // prototype pollution in jQuery.extend(true, …)
	{"CVE-2020-11022", "1.2", "3.5.0"},   // htmlPrefilter: untrusted HTML passed to DOM methods runs script
	{"CVE-2020-11023", "1.0.3", "3.5.0"}, // <option> elements in untrusted HTML run script
}

var (
	// jquery-1.12.4.js, jquery-3.4.1.min.js, jquery-3.4.1.slim.min.js, jquery.1.8.3.min.js. "jquery-ui-…" and
	// "jquery-migrate-…" do not match: the version must follow "jquery" directly.
	jqFileVersion = regexp.MustCompile(`(?i)(?:^|[/"'=])jquery[-.](\d+\.\d+(?:\.\d+)?)(?:\.slim)?(?:\.min)?\.js\b`)
	// /ajax/libs/jquery/1.12.4/jquery.min.js (Google, cdnjs), /jquery@3.4.1/dist/jquery.min.js (jsDelivr, unpkg).
	jqPathVersion = regexp.MustCompile(`(?i)/jquery[/@](\d+\.\d+(?:\.\d+)?)/(?:dist/)?jquery(?:\.slim)?(?:\.min)?\.js\b`)
	// jquery.min.js?ver=3.7.1 (WordPress core) or ?v=.
	jqQueryVersion = regexp.MustCompile(`(?i)/jquery(?:\.slim)?(?:\.min)?\.js\?(?:ver|v)=(\d+\.\d+(?:\.\d+)?)\b`)
	// The banner at the top of every jQuery build: "/*! jQuery v3.4.1 |" or "jQuery JavaScript Library v1.12.4".
	jqBanner = regexp.MustCompile(`jQuery(?: JavaScript Library)? v(\d+\.\d+(?:\.\d+)?)\b`)
	// <script src="…jquery.min.js"> without a version anywhere in the reference.
	jqPlainSrc = regexp.MustCompile(`(?i)<script\b[^>]*\bsrc\s*=\s*["']?([^"'\s>]*/jquery(?:\.slim)?(?:\.min)?\.js)["'\s>]`)
)

// jqueryVersion returns the version and how it was read, from the page alone.
func jqueryVersion(body string) (version, source string) {
	for _, re := range []*regexp.Regexp{jqFileVersion, jqPathVersion, jqQueryVersion} {
		if m := re.FindStringSubmatch(body); m != nil {
			return m[1], "script reference " + strings.Trim(m[0], `/"'=`)
		}
	}
	if m := jqBanner.FindStringSubmatch(body); m != nil {
		return m[1], "banner in the page: " + m[0]
	}
	return "", ""
}

// jqueryFile returns the same-service URL of an unversioned jquery(.min).js the page loads ("" if none).
func jqueryFile(pageURL, body string) string {
	m := jqPlainSrc.FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	base, err := url.Parse(pageURL)
	if err != nil {
		return ""
	}
	ref, err := url.Parse(m[1])
	if err != nil {
		return ""
	}
	abs := base.ResolveReference(ref)
	if abs.Scheme != base.Scheme || abs.Host != base.Host {
		return "" // a CDN or another host: Babylon does not send requests outside the scanned service
	}
	return abs.String()
}

// fetchJQueryBanner reads the first 4 KB of a jQuery file for its version banner.
func fetchJQueryBanner(u string) (string, bool) {
	resp, err := probeClient.Get(u)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", false
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	m := jqBanner.FindStringSubmatch(string(b))
	if m == nil {
		return "", false
	}
	return m[1], true
}

// jqueryFinding reports the advisories a version is inside of, as one finding (Nessus reports them together).
func jqueryFinding(port int, version, source string) *Finding {
	var cves []string
	fixed := ""
	for _, a := range jqueryAdvisories {
		if matcher.Compare(version, a.fixed) >= 0 || (a.introduced != "" && matcher.Compare(version, a.introduced) < 0) {
			continue
		}
		cves = append(cves, a.cve)
		if fixed == "" || matcher.Compare(a.fixed, fixed) > 0 {
			fixed = a.fixed
		}
	}
	if len(cves) == 0 {
		return nil
	}
	return &Finding{Port: port, Proto: "tcp", Key: "jquery", Severity: "medium", CVEs: cves,
		Detection: "version", Confidence: "firm",
		Title:    fmt.Sprintf("jQuery %s < %s Multiple Cross-Site Scripting Vulnerabilities", version, fixed),
		Synopsis: "The web site loads a version of the jQuery JavaScript library with known cross-site scripting flaws.",
		Description: "Older jQuery versions run script contained in HTML, selectors or cross-domain responses that the " +
			"site's own code passes to them. Where the site hands attacker-controlled text to jQuery, this becomes cross-site " +
			"scripting in its users' browsers. CVE-2020-11023 is in CISA's Known Exploited Vulnerabilities catalog.",
		Remediation: fmt.Sprintf("Upgrade jQuery to %s or later (current releases are 3.7 and 4.x) and test the site's scripts; jQuery Migrate helps with removed APIs.", fixed),
		Evidence:    fmt.Sprintf("jQuery %s, from %s", version, source)}
}
