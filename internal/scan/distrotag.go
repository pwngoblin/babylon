package scan

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"babylon/internal/correlate"
	"babylon/internal/model"
	"babylon/internal/pkgver"
	"babylon/internal/store"
)

// Apache and nginx on Debian and Ubuntu say which distribution built them ("Apache/2.4.52 (Ubuntu)", nginx's
// "nginx/1.18.0 (Ubuntu)") but not the package revision. The distribution's advisory data still settles most CVEs
// that an upstream-version match reports, because it records, per release, the package version that fixed each one:
//
//   - fixed in a later upstream version, or not fixed at all: every build of this upstream version in that release is
//     affected, whatever its revision. Reported per CVE as firm.
//   - fixed in a revision of this same upstream version (2.4.52-1ubuntu4.3 for a 2.4.52 banner): whether the host is
//     affected depends on the revision the banner hides. Reported as one tentative finding naming the package
//     version that closes them all, not as one guess per CVE.
//   - fixed in an earlier upstream version, or not listed for this package and release at all: the release's package
//     is not affected. Not reported.
//
// Measured on lab containers (#72): a fully updated Ubuntu 22.04 Apache and nginx gave 90 tentative CVEs from upstream
// matching where a credentialed scan found none; a Debian 12 Apache installed from a 2023-09-04 snapshot gave 72, 68 of
// them confirmed by the credentialed scan.

// distroTag finds the distribution named in a web server's banner or Nmap's extra info.
var distroTag = regexp.MustCompile(`\b(Ubuntu|Debian)\b`)

// tagSource maps Nmap's product name to the distribution's source package. Only products whose banner carries the
// distribution tag and whose source package has the same name on Debian and Ubuntu are listed.
var tagSource = map[string]string{"apache httpd": "apache2", "nginx": "nginx"}

// tagServerCPE names the same two servers by CPE product, as web technology detection reports them.
var tagServerCPE = map[string]bool{"http_server": true, "nginx": true}

var (
	ubuntuEco = regexp.MustCompile(`^Ubuntu:\d+\.\d+(:LTS)?$`)
	debianEco = regexp.MustCompile(`^Debian:\d+$`)
	upstreamV = regexp.MustCompile(`^\d+(\.\d+)+$`)
	// stableUpdate recognises a package version published as an update to a released distribution, as opposed to an
	// upload made before the release: 2.4.59-1~deb12u1, 2.4.38-3+deb10u8, 2.4.52-1ubuntu4.3, 1.18.0-0ubuntu1.4.
	stableUpdate = regexp.MustCompile(`deb\d+u\d+|ubuntu\d+\.\d+`)
)

type tagClass int

const (
	tagNotAffected tagClass = iota // the release's package is not affected
	tagRevision                    // fixed in a revision of the banner's upstream version: depends on the hidden revision
	tagAffected                    // every build of this upstream version in the release is affected
)

// debUpstream strips the epoch and the Debian revision: "1:8.9p1-3ubuntu0.1" -> "8.9p1".
func debUpstream(v string) string {
	if i := strings.IndexByte(v, ':'); i >= 0 {
		v = v[i+1:]
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		v = v[:i]
	}
	return v
}

// noEpoch drops the epoch. The OSV data sometimes records one fix with and one without it (Debian 13 mariadb has
// both 11.8.6-0+deb13u1 and 1:11.8.6-0+deb13u1); ordering releases' fixes must not depend on that.
func noEpoch(v string) string {
	if i := strings.IndexByte(v, ':'); i >= 0 {
		return v[i+1:]
	}
	return v
}

// classifyRanges decides one CVE in one release from its advisory ranges for the package.
func classifyRanges(upstream string, recs []store.PkgAdvisory) (tagClass, string) {
	class, fix := tagNotAffected, ""
	for _, r := range recs {
		if r.Introduced == "" && r.Fixed == "" && r.LastAffected == "" {
			continue // a record without a range says nothing about versions
		}
		if r.Introduced != "" && r.Introduced != "0" && pkgver.Deb(debUpstream(r.Introduced), upstream) > 0 {
			continue // introduced after this upstream version
		}
		c := tagAffected
		switch {
		case r.Fixed != "":
			switch d := pkgver.Deb(debUpstream(r.Fixed), upstream); {
			case d < 0:
				c = tagNotAffected
			case d == 0 && stableUpdate.MatchString(r.Fixed):
				c = tagRevision
			case d == 0:
				// A fix in a revision that is not a stable update ("1.22.1-1" against Debian 12's "1.22.1-9") was
				// uploaded before the release: no build the release ever shipped has the flaw.
				c = tagNotAffected
			}
		case r.LastAffected != "":
			if pkgver.Deb(debUpstream(r.LastAffected), upstream) < 0 {
				c = tagNotAffected
			}
		}
		if c > class || (c == class && c != tagNotAffected && pkgver.Deb(r.Fixed, fix) > 0) {
			class, fix = c, r.Fixed
		}
	}
	return class, fix
}

type tagRelease struct {
	eco  string
	recs map[string][]store.PkgAdvisory // by CVE
}

// tagReleases returns the releases that shipped this upstream version of src. First choice: releases whose advisory
// data has a fix in a revision of exactly this upstream version. When no release has one (Debian 12 shipped Apache
// 2.4.57, and its first fix was already 2.4.59), the releases whose fixes span the version, oldest to newest, are used:
// then no CVE can depend on the revision, and taking the worst verdict over them only keeps more CVEs, never fewer.
func tagReleases(ctx context.Context, st *store.Store, distro, src, upstream string, exactOnly bool) ([]tagRelease, error) {
	ecos, err := st.OSVEcosystems(ctx, distro+":")
	if err != nil {
		return nil, err
	}
	want := debianEco
	if distro == "Ubuntu" {
		want = ubuntuEco
	}
	var exact, span []string
	for _, eco := range ecos {
		if !want.MatchString(eco) {
			continue
		}
		fixed, err := st.OSVFixedVersions(ctx, eco, src)
		if err != nil {
			return nil, err
		}
		// below: the newest fix older than this upstream version; above: the oldest fix newer than it.
		below, above, same := "", "", false
		for _, f := range fixed {
			u := debUpstream(f)
			if !upstreamV.MatchString(u) {
				continue
			}
			switch d := pkgver.Deb(u, upstream); {
			case d == 0:
				same = same || stableUpdate.MatchString(f)
			case d < 0 && (below == "" || pkgver.Deb(noEpoch(f), noEpoch(below)) > 0):
				below = f
			case d > 0 && (above == "" || pkgver.Deb(noEpoch(f), noEpoch(above)) < 0):
				above = f
			}
		}
		switch {
		case same:
			exact = append(exact, eco)
		case above != "" && stableUpdate.MatchString(above) && !stableUpdate.MatchString(below):
			// The release moved past this version in a stable update, and no stable update before that was older:
			// it shipped this version. (Debian 11 went from 2.4.56-1~deb11u2 straight to 2.4.59-1~deb11u1, so a 2.4.57
			// banner is not Debian 11; Debian 13 fixed 2.4.58 before its release, so it is not Debian 13 either.)
			span = append(span, eco)
		}
	}
	use := exact
	if len(use) == 0 && !exactOnly {
		use = span
	}
	var out []tagRelease
	for _, eco := range use {
		advs, err := st.OSVForPackages(ctx, eco, []string{src})
		if err != nil {
			return nil, err
		}
		rel := tagRelease{eco: eco, recs: map[string][]store.PkgAdvisory{}}
		for _, a := range advs {
			cves := a.CVEs
			if len(cves) == 0 {
				if i := strings.Index(a.Advisory, "CVE-"); i >= 0 {
					cves = []string{a.Advisory[i:]}
				}
			}
			for _, c := range cves {
				rel.recs[c] = append(rel.recs[c], a)
			}
		}
		out = append(out, rel)
	}
	return out, nil
}

// distroTagged reports whether a service is an Apache or nginx whose banner names Debian or Ubuntu and gives a plain
// upstream version.
func distroTagged(s store.ServiceInfo) bool {
	return tagSource[strings.ToLower(strings.TrimSpace(s.Product))] != "" && distroTag.MatchString(s.Extra+" "+s.Banner) &&
		upstreamV.MatchString(strings.TrimSpace(s.Version))
}

// distroTagFindings answers an Apache or nginx service whose banner names Debian or Ubuntu from that distribution's
// advisory data. handled is false when it cannot (no tag, another product, a version the data never mentions for any
// release): the caller then uses upstream-version matching, so missing data never turns into "no CVEs".
func distroTagFindings(ctx context.Context, st *store.Store, s store.ServiceInfo) (out []model.Finding, handled bool, err error) {
	if !distroTagged(s) {
		return nil, false, nil
	}
	src := tagSource[strings.ToLower(strings.TrimSpace(s.Product))]
	distro := distroTag.FindStringSubmatch(s.Extra + " " + s.Banner)[1]
	return tagFindings(ctx, st, s, distro, src, strings.TrimSpace(s.Version), strings.TrimSpace(s.Product), "")
}

// hostDistro returns the distribution another service on the same host names ("OpenSSH 8.9p1 Ubuntu 3ubuntu0.13",
// "Apache/2.4.57 (Debian)") and that evidence, or "" when none does or two disagree.
func hostDistro(all []store.ServiceInfo, addr string) (distro, via string) {
	for _, o := range all {
		if o.Address != addr {
			continue
		}
		m := distroTag.FindStringSubmatch(o.Version + " " + o.Extra + " " + o.Banner)
		if m == nil {
			continue
		}
		if distro != "" && distro != m[1] {
			return "", ""
		}
		if distro == "" {
			distro = m[1]
			via = fmt.Sprintf("the service on %d/%s reports %q", o.Port, o.Proto, strings.TrimSpace(o.Product+" "+o.Version+" "+o.Extra))
		}
	}
	return distro, via
}

// inferable reports whether a service is an Apache or nginx with a plain upstream version and no distribution tag.
func inferable(s store.ServiceInfo) bool {
	return tagSource[strings.ToLower(strings.TrimSpace(s.Product))] != "" && !distroTag.MatchString(s.Extra+" "+s.Banner) &&
		upstreamV.MatchString(strings.TrimSpace(s.Version))
}

// inferredTagFindings answers an untagged Apache or nginx (Debian's nginx sends no tag) on a host whose other services
// name Debian or Ubuntu, from that distribution's advisory data. It applies only when a release ships exactly this
// upstream version as a stable update, never by the looser span rule: the package origin is inferred, so the version
// must be one the distribution really ships. handled is false otherwise and the caller matches the upstream version.
func inferredTagFindings(ctx context.Context, st *store.Store, s store.ServiceInfo, all []store.ServiceInfo) ([]model.Finding, bool, error) {
	if !inferable(s) {
		return nil, false, nil
	}
	distro, via := hostDistro(all, s.Address)
	if distro == "" {
		return nil, false, nil
	}
	return tagFindings(ctx, st, s, distro, tagSource[strings.ToLower(strings.TrimSpace(s.Product))], strings.TrimSpace(s.Version), strings.TrimSpace(s.Product), via)
}

// phpTagUpstream accepts a PHP version from web detection as a plain upstream version ("8.2.36").
var phpTagUpstream = regexp.MustCompile(`^(\d+\.\d+)\.\d+$`)

// phpTagFindings answers PHP seen on a web server whose banner names Debian or Ubuntu: mod_php and PHP-FPM behind the
// distribution's Apache/nginx come from the same archive. Debian's PHP sends no revision ("X-Powered-By: PHP/8.2.36"),
// so it gets the same three-way verdict as the server itself.
func phpTagFindings(ctx context.Context, st *store.Store, base store.ServiceInfo, version string) ([]model.Finding, bool, error) {
	m := phpTagUpstream.FindStringSubmatch(version)
	if m == nil || !distroTagged(base) {
		return nil, false, nil
	}
	distro := distroTag.FindStringSubmatch(base.Extra + " " + base.Banner)[1]
	return tagFindings(ctx, st, base, distro, "php"+m[1], version, "PHP", "")
}

// tagFindings gives the three-way verdict for one source package whose upstream version, but not revision, is known.
func tagFindings(ctx context.Context, st *store.Store, s store.ServiceInfo, distro, src, upstream, prod, inferredVia string) (out []model.Finding, handled bool, err error) {
	rels, err := tagReleases(ctx, st, distro, src, upstream, inferredVia != "")
	if err != nil || len(rels) == 0 {
		return nil, false, err
	}
	// The worst class over every candidate release: a CVE is dropped only if no release that ships this version has it.
	type verdict struct {
		class tagClass
		fix   string
		eco   string
	}
	by := map[string]verdict{}
	var names []string
	for _, r := range rels {
		names = append(names, r.eco)
		for cve, recs := range r.recs {
			c, fix := classifyRanges(upstream, recs)
			if v, ok := by[cve]; !ok || c > v.class || (c == v.class && pkgver.Deb(fix, v.fix) > 0) {
				by[cve] = verdict{c, fix, r.eco}
			}
		}
	}
	// An advisory with no fixed version is not reported, as in the credentialed audit: there is nothing to upgrade to,
	// and Debian keeps such records open for decades-old, disputed CVEs (CVE-2003-1307 against apache2).
	var cves []string
	for c, v := range by {
		if v.class != tagNotAffected && v.fix != "" {
			cves = append(cves, c)
		}
	}
	sort.Strings(cves)
	scores, err := st.CVSSScores(ctx, cves)
	if err != nil {
		return nil, false, err
	}
	releases := strings.Join(names, ", ")
	// pkgLabel and how say where the distribution came from: the banner itself, or another service on the host.
	pkgLabel, how := distro+" package", ""
	if inferredVia != "" {
		pkgLabel = distro + " package, inferred"
		how = fmt.Sprintf("\nThe banner names no distribution; %s, and %s ships exactly %s %s, so it is taken to be %s's package. A server built from source or installed from another repository would make these results wrong: a credentialed scan settles it.",
			inferredVia, releases, src, upstream, distro)
	}
	banner := strings.TrimSpace(strings.TrimSpace(s.Product+" "+s.Version) + " " + s.Extra)
	if !strings.EqualFold(prod, strings.TrimSpace(s.Product)) {
		banner = fmt.Sprintf("%s %s (web detection), served by %s", prod, upstream, banner)
	}
	var revCVEs []string
	revFix, revMax := map[string]string{}, 0.0
	for _, c := range cves {
		v := by[c]
		var cvss *float64
		if sc, ok := scores[c]; ok {
			cvss = &sc
		}
		if v.class == tagRevision {
			revCVEs = append(revCVEs, c)
			if pkgver.Deb(v.fix, revFix[v.eco]) > 0 {
				revFix[v.eco] = v.fix
			}
			if cvss != nil && *cvss > revMax {
				revMax = *cvss
			}
			continue
		}
		remediation := fmt.Sprintf("Upgrade the %s package to %s or later (apt-get install --only-upgrade %s).", src, v.fix, src)
		out = append(out, model.Finding{
			Fingerprint: correlate.Fingerprint(s.Address, s.Port, s.Proto, []string{c}, "distro-tag:"+src),
			Address:     s.Address, Port: s.Port, Proto: s.Proto,
			Title:    fmt.Sprintf("%s: %s %s (%s)", c, prod, upstream, pkgLabel),
			Family:   "Vulnerable software (version match)",
			Severity: severityFromCVSS(cvss), CVSS: cvss, CVEs: []string{c},
			Synopsis: fmt.Sprintf("The banner shows %s's %s %s. %s's advisory data lists every %s build of %s in %s as affected by %s.",
				distro, prod, upstream, distro, src, upstream, v.eco, c),
			Remediation: remediation, Solution: "VendorFix",
			Confidence: model.ConfFirm, Detection: "version", Engine: "banner-advisory", EngineRef: "distro-tag:" + src,
			Evidence: fmt.Sprintf("Banner: %s on %d/%s\n%s (%s): %s is fixed in %s, a later upstream version, so the package revision the banner hides does not matter.",
				banner, s.Port, s.Proto, v.eco, src, c, v.fix) + how,
			Product: prod, Version: upstream,
		})
	}
	if len(revCVEs) > 0 {
		sev := "medium"
		if revMax > 0 {
			sev = severityFromCVSS(&revMax)
		}
		var cvss *float64
		if revMax > 0 {
			cvss = &revMax
		}
		var fixes []string
		for _, eco := range names {
			if f := revFix[eco]; f != "" {
				fixes = append(fixes, f+" ("+eco+")")
			}
		}
		fixList := strings.Join(fixes, " or ")
		out = append(out, model.Finding{
			Fingerprint: correlate.Fingerprint(s.Address, s.Port, s.Proto, nil, "distro-revision:"+src+":"+upstream),
			Address:     s.Address, Port: s.Port, Proto: s.Proto,
			Title:    fmt.Sprintf("%s %s (%s): %d CVEs fixed in package updates, patch level unknown", prod, upstream, pkgLabel, len(revCVEs)),
			Family:   "Vulnerable software (version match)",
			Severity: sev, CVSS: cvss, CVEs: revCVEs,
			Synopsis: fmt.Sprintf("%s fixed %d CVEs in updates to its %s %s package. The banner does not show which update is installed, so the host is affected only if %s is older than %s.",
				distro, len(revCVEs), src, upstream, src, fixList),
			Remediation: fmt.Sprintf("Make sure the %s package is at %s or later (apt-get install --only-upgrade %s). A credentialed scan reads the installed version and settles each CVE.", src, fixList, src),
			Solution:    "VendorFix",
			Confidence:  model.ConfTentative, Detection: "version", Engine: "banner-advisory", EngineRef: "distro-revision:" + src,
			Evidence: fmt.Sprintf("Banner: %s on %d/%s\n%s advisory data (%s) fixes each of these CVEs in a revision of %s %s; the latest such fix is %s.\nCVEs: %s",
				banner, s.Port, s.Proto, distro, releases, src, upstream, fixList, strings.Join(revCVEs, ", ")) + how,
			Product: prod, Version: upstream,
		})
	}
	return out, true, nil
}
