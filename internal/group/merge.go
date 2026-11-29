package group

import (
	"sort"

	"babylon/internal/store"
)

// Corroboration records a port-level finding that was folded into a host-level
// package finding because both report the same CVE(s) on the same host. Nothing
// is lost: the folded finding's identity, engines and evidence summary stay
// attached to the merged item.
type Corroboration struct {
	FindingID  int64    `json:"finding_id"`
	Port       int      `json:"port"`
	Proto      string   `json:"proto,omitempty"`
	Title      string   `json:"title"`
	Confidence string   `json:"confidence"`
	Detection  string   `json:"detection"`
	Engines    []string `json:"engines,omitempty"`
}

// Merge applies the one-vulnerability-one-finding rule across sources: a
// finding on a port (a Nuclei template, a version match) whose CVEs are all
// reported by a credentialed package finding on the same host is the same
// vulnerability seen from the network, so it is folded into the package
// finding. Stored fingerprints and triage ids are never touched; this only
// shapes what is presented.
//
// Only findings in rows take part: a triaged finding is filtered out by the
// caller first, so triaging either side never hides the other. A port finding
// with a CVE the package audit does not report stays separate (partial overlap
// is not the same claim).
//
// kept preserves the input order. also maps a kept package finding's id to the
// findings folded into it; folded lists them so callers can fix up counts.
func Merge(rows []store.FindingRow) (kept []store.FindingRow, also map[int64][]Corroboration, folded []store.FindingRow) {
	pkgsByHost := map[string][]int{}
	for i, r := range rows {
		if isPackage(r) {
			pkgsByHost[r.Address] = append(pkgsByHost[r.Address], i)
		}
	}
	if len(pkgsByHost) == 0 {
		return rows, nil, nil
	}
	out := make([]store.FindingRow, len(rows))
	copy(out, rows)
	drop := make([]bool, len(rows))
	also = map[int64][]Corroboration{}
	for i, r := range rows {
		if isPackage(r) || r.Port == 0 || len(r.CVEs) == 0 {
			continue
		}
		pkgs := pkgsByHost[r.Address]
		if len(pkgs) == 0 {
			continue
		}
		covered := map[string]bool{}
		var hits []int
		for _, pi := range pkgs {
			shared := false
			for _, pc := range rows[pi].CVEs {
				for _, c := range r.CVEs {
					if pc == c {
						covered[c] = true
						shared = true
					}
				}
			}
			if shared {
				hits = append(hits, pi)
			}
		}
		if len(covered) != len(r.CVEs) {
			continue // some CVE is not backed by a package finding
		}
		drop[i] = true
		folded = append(folded, r)
		c := Corroboration{FindingID: r.ID, Port: r.Port, Proto: r.Proto, Title: r.Title, Confidence: r.Confidence,
			Detection: r.Detection, Engines: r.Engines}
		for _, pi := range hits {
			p := &out[pi]
			also[p.ID] = append(also[p.ID], c)
			p.Engines = unionStrings(p.Engines, r.Engines)
			p.KEV = p.KEV || r.KEV
			p.Exploits = unionStrings(p.Exploits, r.Exploits)
		}
	}
	for i := range out {
		if !drop[i] {
			kept = append(kept, out[i])
		}
	}
	if len(folded) == 0 {
		return rows, nil, nil
	}
	return kept, also, folded
}

func isPackage(r store.FindingRow) bool { return r.Family == familyPackage && r.Port == 0 }

func unionStrings(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append(append([]string{}, a...), b...) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
