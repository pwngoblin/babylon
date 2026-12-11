package matcher

import (
	"fmt"
	"regexp"
	"strings"

	"babylon/internal/store"
)

// Description gap fill (#152). NVD sometimes describes a product's affected versions as a list of exact versions instead
// of a range, and the list stops short of what the CVE's own text says. Measured on the Vulhub baseline: CVE-2012-2122
// lists Oracle MySQL 5.5.10 to 5.5.21 one by one, while the description says "5.5.x before 5.5.24" and Vulhub
// demonstrates the bypass on 5.5.23. A version in such a gap is reported only when all of these hold:
//
//  1. every NVD row for this CVE and product is an exact version (no ranges): the list is NVD's whole statement;
//  2. NVD lists at least one version of the scanned version's branch, and the scanned version is above all of them:
//     the gap is at the top of a branch NVD already calls affected, not somewhere NVD may have left out on purpose;
//  3. the description bounds that branch ("5.5.x before 5.5.24") in the part of the text that names this product,
//     not another one in the same sentence ("... and MariaDB 5.5.x before 5.5.23").
//
// Such a hit is tentative and says where its range came from.

// basisDescription marks a hit whose range comes from the CVE description, not from NVD's configuration.
const basisDescription = "description"

// branchClause is "5.5.x before 5.5.24" or "5.5.x through 5.5.23": a bound for one release branch.
var branchClause = regexp.MustCompile(`(?i)\b(\d+(?:\.\d+)*)\.x\s+(?:versions?\s+)?(before|prior to|through)\s+v?(\d+(?:\.\d+)+)\b`)

// productStart is a capitalised name followed by a version or branch: where the text starts talking about a product
// ("Oracle MySQL 5.1.x", "MariaDB 5.1.x", "nginx 1.2"). Used to end the part of the description about our product.
var productStart = regexp.MustCompile(`\b([A-Z][A-Za-z0-9+_-]*(?:\s+[A-Z][A-Za-z0-9+_-]*)?)\s+v?\d+(?:\.\d+)*\.(?:x|\d)`)

// productSegments returns the parts of desc that talk about product (the NVD product name, "mysql", "http_server"):
// from each mention of the product to the next mention of a different product.
func productSegments(desc, product string) []string {
	name := strings.ReplaceAll(strings.ToLower(product), "_", " ")
	if name == "" {
		return nil
	}
	nameRe := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(name) + `\b`)
	var out []string
	for _, m := range nameRe.FindAllStringIndex(desc, -1) {
		end := len(desc)
		for _, o := range productStart.FindAllStringSubmatchIndex(desc[m[1]:], -1) {
			other := desc[m[1]+o[2] : m[1]+o[3]]
			if !nameRe.MatchString(other) {
				end = m[1] + o[0]
				break
			}
		}
		out = append(out, desc[m[0]:end])
	}
	return out
}

// branchOf returns the first n dot-separated numeric parts of v ("5.5.23", 2 -> "5.5").
func branchOf(v string, n int) string {
	parts := strings.Split(CleanVersion(v), ".")
	if len(parts) < n {
		return ""
	}
	return strings.Join(parts[:n], ".")
}

// descriptionGap returns a hit for version when the CVE's NVD rows for this product are an exact list that stops short
// and the description bounds the version's branch for this product (see the conditions above). ok=false otherwise.
func descriptionGap(version, product string, rows []store.MatchRow) (h Hit, ok bool) {
	if len(rows) == 0 || rows[0].Description == "" {
		return Hit{}, false
	}
	var listed []string
	for _, r := range rows {
		if r.Source == "cna" || r.Match.TargetSW != "" {
			continue
		}
		if r.Match.Exact == "" {
			return Hit{}, false // NVD gives a range for this product: it is the statement, nothing to fill
		}
		listed = append(listed, r.Match.Exact)
	}
	if len(listed) == 0 {
		return Hit{}, false
	}
	for _, seg := range productSegments(rows[0].Description, product) {
		for _, c := range branchClause.FindAllStringSubmatch(seg, -1) {
			branch, kind, bound := c[1], strings.ToLower(c[2]), c[3]
			n := strings.Count(branch, ".") + 1
			if branchOf(version, n) != branch || branchOf(bound, n) != branch {
				continue
			}
			inside := Compare(version, bound) < 0
			if kind == "through" {
				inside = Compare(version, bound) <= 0
			}
			if !inside {
				continue
			}
			top := ""
			for _, l := range listed {
				if branchOf(l, n) == branch && (top == "" || Compare(l, top) > 0) {
					top = l
				}
			}
			if top == "" || Compare(version, top) <= 0 {
				continue // NVD lists nothing in this branch, or the version is inside the list (then the list decides)
			}
			r := rows[0]
			h = Hit{CVE: r.CVE, Description: r.Description, CVSS: r.CVSS, Vector: r.Vector, Version: version,
				Basis: basisDescription, Confidence: "tentative",
				Range: fmt.Sprintf("%s.x %s %s (CVE description; NVD lists this branch only up to %s)", branch, kind, bound, top),
				Caveat: "NVD lists the affected versions of this product one by one and the list stops at " + top +
					"; the CVE description says " + c[0] + ". Reported from the description, so as a possibility."}
			if kind != "through" {
				h.FixedIn = bound
			}
			return h, true
		}
	}
	return Hit{}, false
}
