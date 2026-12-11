package matcher

import (
	"context"
	"regexp"
	"sort"
	"strings"

	"babylon/internal/intel"
	"babylon/internal/store"
)

// Source is the vulnerability index the matcher reads.
type Source interface {
	CPEMatches(ctx context.Context, vendor, product string) ([]store.MatchRow, error)
	VendorsForProduct(ctx context.Context, product string) ([]string, error)
}

// Service is one detected network service.
type Service struct {
	Address, Proto, Name, Product, Version, Extra, Banner, OS string
	Port                                                      int
	CPEs                                                      []string
}

// Hit is one CVE that a detected version falls inside the vulnerable range of.
type Hit struct {
	CVE         string
	Description string
	CVSS        *float64
	Vector      string
	Vendor      string // NVD vendor/product the hit came from
	Product     string
	Version     string // detected upstream version
	Range       string // human-readable vulnerable range
	FixedIn     string // first fixed upstream version if the range gives one
	Confidence  string
	Caveat      string
	// Basis is "" for an ordinary match (NVD ranges, or cvelist ranges where NVD has none) and "vendor-cna" when only
	// the vendor's own advisory range includes the version while NVD's configuration for the CVE does not.
	Basis string
}

// Stats says why a service produced no (or few) hits, so coverage reports can
// tell "not vulnerable" from "could not be checked".
type Stats struct {
	Checked   bool   // a product and version were available to match
	Reason    string // set when Checked is false
	Unbounded int    // ranges with no version bound that were skipped as too broad
	AliasUsed string // non-empty when a vendor alias or unique-vendor fallback found the data
}

type target struct{ vendor, product, version string }

func targets(s Service) []target {
	var out []target
	seen := map[string]bool{}
	add := func(v, p, ver string) {
		ver = UnwrapMariaDB(ver)
		if v == "" || p == "" || ver == "" {
			return
		}
		k := v + ":" + p + ":" + ver
		if !seen[k] {
			seen[k] = true
			out = append(out, target{v, p, ver})
		}
	}
	for _, raw := range s.CPEs {
		c, ok := intel.ParseCPE(raw)
		if !ok || c.Part != "a" {
			continue
		}
		ver := c.Version
		if c.Update != "" && ver != "" {
			ver += c.Update
		}
		if ver == "" {
			ver = CleanVersion(s.Version)
		}
		add(c.Vendor, c.Product, ver)
	}
	if len(out) == 0 {
		if vp, ok := productNames[strings.ToLower(strings.TrimSpace(s.Product))]; ok {
			v, p, _ := strings.Cut(vp, ":")
			add(v, p, CleanVersion(s.Version))
		}
	}
	return out
}

// Match finds CVEs whose vulnerable ranges contain the service's version.
func Match(ctx context.Context, src Source, s Service) ([]Hit, Stats, error) {
	if why := ImpreciseVersion(s.Version); why != "" {
		return nil, Stats{Reason: why}, nil
	}
	ts := targets(s)
	if len(ts) == 0 {
		return nil, Stats{Reason: "no product/version identified"}, nil
	}
	st := Stats{Checked: true}
	byCVE := map[string]*Hit{}
	for _, t := range ts {
		cands := Candidates(t.vendor, t.product)
		rowsFor := map[[2]string][]store.MatchRow{}
		total := 0
		for _, c := range cands {
			rows, err := src.CPEMatches(ctx, c[0], c[1])
			if err != nil {
				return nil, st, err
			}
			rows = tightenOpenStarts(rows)
			rowsFor[c] = rows
			total += len(rows)
		}
		if total == 0 { // unknown vendor spelling: accept the product if only one vendor has it
			vs, err := src.VendorsForProduct(ctx, t.product)
			if err != nil {
				return nil, st, err
			}
			if len(vs) == 1 {
				c := [2]string{vs[0], t.product}
				rows, err := src.CPEMatches(ctx, c[0], c[1])
				if err != nil {
					return nil, st, err
				}
				rows = tightenOpenStarts(rows)
				rowsFor[c] = rows
				cands = append(cands, c)
				st.AliasUsed = vs[0] + ":" + t.product
			}
		} else if len(cands) > 1 || cands[0] != [2]string{t.vendor, t.product} {
			st.AliasUsed = "alias"
		}
		conf, caveat := Assess(t.product, strings.Join([]string{s.Banner, s.Version, s.Extra, s.Product}, " "), s.OS)
		consider := func(r store.MatchRow, c [2]string, vendorOnly bool) {
			if r.Match.TargetSW != "" {
				return // plugin/extension for another platform, not the product itself
			}
			bounded, ok := inRange(t.version, r.Match)
			if !bounded {
				if !vendorOnly {
					st.Unbounded++
				}
				return
			}
			if !ok {
				return
			}
			h, exists := byCVE[r.CVE]
			if !exists {
				h = &Hit{CVE: r.CVE, Description: r.Description, CVSS: r.CVSS, Vector: r.Vector,
					Vendor: c[0], Product: c[1], Version: t.version, Confidence: conf, Caveat: caveat}
				if bd := distroBound(t.version, r.Match, r.Description); bd != "" {
					h.Basis, h.Confidence = "distro-package", "tentative"
					h.Caveat = strings.TrimSpace(h.Caveat + " NVD bounds this CVE by a distribution's package version (" + bd +
						"), and the description names a distribution: it may concern that distribution's package only, not the upstream release.")
				}
				if vendorOnly {
					h.Basis = "vendor-cna"
					h.Confidence = "tentative"
					note := "The vendor's own advisory range includes this version, but NVD's configuration for this CVE does not: the two sources disagree, so this is reported as a possibility."
					if h.Caveat != "" {
						h.Caveat += " " + note
					} else {
						h.Caveat = note
					}
				}
				byCVE[r.CVE] = h
			} else if h.Basis == "distro-package" && distroBound(t.version, r.Match, r.Description) == "" {
				h.Basis, h.Confidence, h.Caveat = "", conf, caveat // an upstream range includes the version too
			}
			h.Range = describeRange(r.Match)
			if fx := fixedIn(r.Match); fx != "" && (h.FixedIn == "" || Compare(fx, h.FixedIn) > 0) {
				h.FixedIn = fx
			}
		}
		for _, c := range cands {
			for _, r := range rowsFor[c] {
				if r.Source != "cna" {
					consider(r, c, false)
				}
			}
		}
		// The vendor's own ranges can also be narrower than NVD's: when the vendor CNA published bounded ranges for this
		// CVE and product and none contains the version, the NVD match stays but becomes tentative. Measured:
		// CVE-2026-56449, NVD "2.4.0 to < 2.4.69", Apache's advisory "Affects: 2.4.68" only; Apache 2.4.25 and 2.4.49
		// were reported as confirmed.
		narrowByVendor(byCVE, cands, rowsFor, t.version)
		// The vendor CNA's ranges only add CVEs the other sources did not match, never change one they did.
		for _, c := range cands {
			for _, r := range rowsFor[c] {
				if r.Source == "cna" {
					if _, done := byCVE[r.CVE]; !done {
						consider(r, c, true)
					}
				}
			}
		}
		// Last, and only for CVEs nothing else matched: an exact-version list in NVD that stops short of what the CVE's own
		// description says for this product's branch (see describe.go).
		for _, c := range cands {
			perCVE := map[string][]store.MatchRow{}
			var order []string
			for _, r := range rowsFor[c] {
				if _, seen := perCVE[r.CVE]; !seen {
					order = append(order, r.CVE)
				}
				perCVE[r.CVE] = append(perCVE[r.CVE], r)
			}
			for _, cve := range order {
				if _, done := byCVE[cve]; done {
					continue
				}
				if h, ok := descriptionGap(t.version, c[1], perCVE[cve]); ok {
					h.Vendor, h.Product = c[0], c[1]
					if caveat != "" {
						h.Caveat = caveat + " " + h.Caveat
					}
					byCVE[cve] = &h
				}
			}
		}
	}
	hits := make([]Hit, 0, len(byCVE))
	for _, h := range byCVE {
		hits = append(hits, *h)
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].CVE < hits[j].CVE })
	return hits, st, nil
}

// tightenOpenStarts repairs an NVD range that has an upper bound but no lower bound ("< 7.0.35"), which matches every
// older version of the product. When the CVE record's own CNA ranges for the same product contain a range with the same
// upper bound and a lower bound ("7.0.0 to < 7.0.35"), the CNA's lower bound is used. Measured: MongoDB 4.4.30 matched
// CVE-2026-9753 only because of the missing lower bound (the CNA range starts at 7.0.0). Rows without such a CNA range
// are left as they are.
func tightenOpenStarts(rows []store.MatchRow) []store.MatchRow {
	type key struct{ cve, endIncl, endExcl string }
	cna := map[key]store.CPEMatch{}
	for _, r := range rows {
		m := r.Match
		if r.Source == "nvd" || (m.StartIncl == "" && m.StartExcl == "") || (m.EndIncl == "" && m.EndExcl == "") {
			continue
		}
		cna[key{r.CVE, m.EndIncl, m.EndExcl}] = m
	}
	if len(cna) == 0 {
		return rows
	}
	out := make([]store.MatchRow, len(rows))
	copy(out, rows)
	for i, r := range out {
		m := r.Match
		if r.Source != "nvd" || m.Exact != "" || m.StartIncl != "" || m.StartExcl != "" || (m.EndIncl == "" && m.EndExcl == "") {
			continue
		}
		if c, ok := cna[key{r.CVE, m.EndIncl, m.EndExcl}]; ok {
			out[i].Match.StartIncl, out[i].Match.StartExcl = c.StartIncl, c.StartExcl
		}
	}
	return out
}

// inRange reports whether the version is inside the match. bounded=false means
// the entry names no version at all ("every version"), which is skipped rather
// than treated as a hit: it is overwhelmingly noise for an unauthenticated scan.
func inRange(ver string, m store.CPEMatch) (bounded, in bool) {
	if m.Exact != "" {
		return true, Compare(ver, m.Exact) == 0
	}
	if m.StartIncl == "" && m.StartExcl == "" && m.EndIncl == "" && m.EndExcl == "" {
		return false, false
	}
	// Some NVD entries bound a product by a git snapshot date ("< 2025-01-13", ffmpeg does this). A release number is
	// not comparable with a date: 9.0.2 is not "before" 2025-01-13, and comparing them numerically says it is.
	if !dateLike(ver) && (dateLike(m.StartIncl) || dateLike(m.StartExcl) || dateLike(m.EndIncl) || dateLike(m.EndExcl)) {
		return true, false
	}
	if m.StartIncl != "" && Compare(ver, m.StartIncl) < 0 {
		return true, false
	}
	if m.StartExcl != "" && Compare(ver, m.StartExcl) <= 0 {
		return true, false
	}
	if m.EndIncl != "" && Compare(ver, m.EndIncl) > 0 {
		return true, false
	}
	if m.EndExcl != "" && Compare(ver, m.EndExcl) >= 0 {
		return true, false
	}
	return true, true
}

var dateRe = regexp.MustCompile(`^(19|20)\d{2}-?(0[1-9]|1[0-2])-?(0[1-9]|[12]\d|3[01])$`)

// dateLike reports a YYYY-MM-DD or YYYYMMDD version.
func dateLike(v string) bool { return dateRe.MatchString(strings.TrimSpace(v)) }

func describeRange(m store.CPEMatch) string {
	if m.Exact != "" {
		return "= " + m.Exact
	}
	var parts []string
	if m.StartIncl != "" {
		parts = append(parts, ">= "+m.StartIncl)
	}
	if m.StartExcl != "" {
		parts = append(parts, "> "+m.StartExcl)
	}
	if m.EndIncl != "" {
		parts = append(parts, "<= "+m.EndIncl)
	}
	if m.EndExcl != "" {
		parts = append(parts, "< "+m.EndExcl)
	}
	return strings.Join(parts, ", ")
}

func fixedIn(m store.CPEMatch) string { return m.EndExcl }

// A distribution package version: a dotted upstream release followed by a packaging release ("9.0.35-3.39.1",
// "3.3.1-1", "5.6.1-lp151.3.7"). Dates ("2022-04-29") have no dot before the dash and are handled by dateLike.
var pkgReleaseRe = regexp.MustCompile(`^\d+(\.\d+)+[a-z0-9~+]*-[0-9a-z][0-9a-z.+~]*$`)

var distroNameRe = regexp.MustCompile(`(?i)\b(open)?suse\b|\bred hat\b|\bdebian\b|\bubuntu\b|\bfedora\b|\bgentoo\b|\bmageia\b|\bamazon linux\b|\boracle linux\b|\balpine linux\b|\bcentos\b`)

// distroBound returns the bound when an NVD range is written in a distribution's package versions while the
// detected version is a plain upstream release, and the CVE's description names a distribution. CVE-2020-8022 is
// a SUSE packaging bug that NVD bounds by "< 9.0.35-3.39.1", so upstream Tomcat 8.5.50 falls inside it. Vendors whose
// own scheme uses a dash (Citrix "13.1-49.15") are left alone unless the description names a distribution.
func distroBound(version string, m store.CPEMatch, description string) string {
	if strings.Contains(version, "-") || !distroNameRe.MatchString(description) {
		return ""
	}
	for _, b := range []string{m.Exact, m.StartIncl, m.StartExcl, m.EndIncl, m.EndExcl} {
		if b != "" && pkgReleaseRe.MatchString(strings.ToLower(b)) {
			return b
		}
	}
	return ""
}

// vendorNarrowNote is the caveat on an NVD match that the vendor's own advisory range excludes.
const vendorNarrowNote = "NVD's configuration includes this version, but the vendor's own advisory range does not: the two sources disagree, so this is reported as a possibility."

// narrowByVendor marks NVD hits tentative when the vendor CNA's bounded ranges for the same CVE and product all
// exclude the version. Hits without vendor ranges are untouched.
func narrowByVendor(byCVE map[string]*Hit, cands [][2]string, rowsFor map[[2]string][]store.MatchRow, version string) {
	type state struct{ ranges, contains bool }
	seen := map[string]*state{}
	for _, c := range cands {
		for _, r := range rowsFor[c] {
			if r.Source != "cna" || r.Match.TargetSW != "" {
				continue
			}
			h, ok := byCVE[r.CVE]
			if !ok || h.Basis != "" || h.Vendor != c[0] || h.Product != c[1] {
				continue
			}
			bounded, in := inRange(version, r.Match)
			if !bounded {
				continue
			}
			s := seen[r.CVE]
			if s == nil {
				s = &state{}
				seen[r.CVE] = s
			}
			s.ranges = true
			s.contains = s.contains || in
		}
	}
	for cve, s := range seen {
		if s.ranges && !s.contains {
			h := byCVE[cve]
			h.Basis = "vendor-cna-excludes"
			h.Confidence = "tentative"
			if h.Caveat != "" {
				h.Caveat += " " + vendorNarrowNote
			} else {
				h.Caveat = vendorNarrowNote
			}
		}
	}
}
