package intel

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"babylon/internal/store"
)

// StaleAfter says how old a feed may get before scans that depend on it are untrustworthy: stale data looks
// exactly like "no vulnerabilities". Values reflect how often each source publishes.
func StaleAfter(name string) time.Duration {
	switch {
	case name == "kev" || name == "epss" || strings.HasPrefix(name, "osv:"):
		return 3 * 24 * time.Hour
	case name == "nvd" || name == "cvelist":
		return 7 * 24 * time.Hour
	case name == "nuclei-templates" || name == "exploitdb" || name == "metasploit":
		return 14 * 24 * time.Hour
	case name == "msrc" || name == "apple":
		return 35 * 24 * time.Hour
	}
	return 0 // sub-records such as apple:14.7.2 are not feeds of their own
}

// Freshness is one data-quality warning about the feeds a scan used.
type Freshness struct {
	Feed    string `json:"feed"`
	Problem string `json:"problem"` // stale | missing
	AgeDays int    `json:"age_days,omitempty"`
	Message string `json:"message"`
}

// Assess compares the feed snapshot taken at scan start with the freshness limits. Feeds that a scan did not depend
// on are not warned about: osv:<ecosystem> only counts for ecosystems that were audited, msrc for Windows, apple for
// macOS. kev and nvd are always relevant; a scan with no snapshot of them was matched against nothing.
func Assess(snap []store.FeedSnap, at time.Time, ecosystems []string, windows, mac bool) []Freshness {
	for i, e := range ecosystems { // "Debian:12" -> feed "osv:Debian"
		if j := strings.IndexByte(e, ':'); j > 0 {
			ecosystems[i] = e[:j]
		}
	}
	have := map[string]store.FeedSnap{}
	for _, f := range snap {
		have[f.Name] = f
	}
	relevant := func(name string) bool {
		switch {
		case strings.HasPrefix(name, "osv:"):
			for _, e := range ecosystems {
				if strings.EqualFold(name, "osv:"+e) {
					return true
				}
			}
			return false
		case name == "msrc":
			return windows
		case name == "apple":
			return mac
		case name == "nuclei-templates", name == "exploitdb", name == "metasploit":
			return false // add detection breadth, not correctness of a verdict
		}
		return true
	}
	var out []Freshness
	for _, req := range []string{"kev", "nvd"} {
		if _, ok := have[req]; !ok {
			out = append(out, Freshness{Feed: req, Problem: "missing", Message: req + " data was never downloaded; matches and exploited-in-the-wild flags are incomplete (run babylon update-feeds)"})
		}
	}
	for _, e := range ecosystems {
		if _, ok := have["osv:"+e]; !ok {
			out = append(out, Freshness{Feed: "osv:" + e, Problem: "missing", Message: "no advisory data for " + e + "; the package audit could not report missing patches"})
		}
	}
	names := make([]string, 0, len(have))
	for n := range have {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		lim := StaleAfter(n)
		if lim == 0 || !relevant(n) {
			continue
		}
		t, err := time.Parse(time.RFC3339, have[n].FetchedAt)
		if err != nil || at.Sub(t) <= lim {
			continue
		}
		days := int(at.Sub(t).Hours() / 24)
		out = append(out, Freshness{Feed: n, Problem: "stale", AgeDays: days,
			Message: fmt.Sprintf("%s data was %d days old when the scan started (limit %d); vulnerabilities published since are not reported", n, days, int(lim.Hours()/24))})
	}
	return out
}
