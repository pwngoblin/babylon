package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"babylon/internal/audit"
	"babylon/internal/correlate"
	"babylon/internal/model"
	"babylon/internal/store"
)

// Some Debian/Ubuntu servers put the whole package build in their version string, as the OpenSSH banner does
// (bannerpkg.go): MySQL's handshake ("8.0.46-0ubuntu0.22.04.6"), MariaDB's ("10.11.19-MariaDB-0+deb12u1") and PHP's
// X-Powered-By header on Ubuntu ("PHP/8.1.2-1ubuntu2.29"). That is the installed package version, so the
// distribution's advisories answer each CVE exactly, the same way the credentialed audit does.
//
// Measured on the lab (#72, credentialed scan of the same container as the oracle): current Ubuntu 22.04 MySQL gave 62
// tentative CVEs and PHP 80, where the credentialed scan found none; a Debian 12 MariaDB from a 2023 snapshot gave 23
// CVEs, 8 of them right, against 19 real.

// pkgBuild is a package build read from a banner.
type pkgBuild struct {
	distro    string // "Debian" or "Ubuntu"
	release   string // "12", "22.04"; empty when the build string does not say
	src       string // source package
	upstream  string // "8.0.46"
	installed string // full version without epoch: "8.0.46-0ubuntu0.22.04.6"
	seen      string // where it was read, for the evidence
}

var (
	mysqlUbuntuBuild = regexp.MustCompile(`^(\d+\.\d+)\.\d+-\d+ubuntu0\.(\d+\.\d+)\.\d+$`)
	mariadbBuild     = regexp.MustCompile(`((\d+\.\d+)\.\d+)-MariaDB-([0-9][0-9A-Za-z.+~:]*)`)
	phpPoweredBy     = regexp.MustCompile(`(?im)^\s*X-Powered-By:\s*PHP/((\d+\.\d+)\.\d+)-([0-9][0-9A-Za-z.+~]*)\s*$`)
	ubuntuInRevision = regexp.MustCompile(`ubuntu0\.(\d+\.\d+)\.\d+`)
	debInRevision    = regexp.MustCompile(`deb(\d+)u\d+`)
)

// releaseOf reads the release a revision names (0ubuntu0.22.04.1, 0+deb12u1), if it names one.
func releaseOf(rev string) (distro, release string) {
	if m := ubuntuInRevision.FindStringSubmatch(rev); m != nil {
		return "Ubuntu", m[1]
	}
	if m := debInRevision.FindStringSubmatch(rev); m != nil {
		return "Debian", m[1]
	}
	if strings.Contains(rev, "ubuntu") {
		return "Ubuntu", ""
	}
	return "Debian", ""
}

// dbBuild reads a MySQL or MariaDB handshake. Builds from the vendors' own repositories ("+maria~deb12",
// "-1debian12") are not distribution packages and are left to upstream matching.
func dbBuild(s store.ServiceInfo) (pkgBuild, bool) {
	prod := strings.ToLower(s.Product)
	if prod == "mysql" {
		if m := mysqlUbuntuBuild.FindStringSubmatch(strings.TrimSpace(s.Version)); m != nil {
			v := strings.TrimSpace(s.Version)
			return pkgBuild{distro: "Ubuntu", release: m[2], src: "mysql-" + m[1], upstream: v[:strings.IndexByte(v, '-')],
				installed: v, seen: "MySQL handshake: " + v}, true
		}
		return pkgBuild{}, false
	}
	if prod != "mariadb" {
		return pkgBuild{}, false
	}
	m := mariadbBuild.FindStringSubmatch(s.Banner)
	if m == nil || strings.Contains(m[3], "maria") {
		return pkgBuild{}, false
	}
	distro, rel := releaseOf(m[3])
	src := "mariadb"
	if distro == "Ubuntu" && rel != "" && rel < "24.04" {
		src = "mariadb-" + m[2] // Ubuntu named the source package by branch until 24.04
	}
	return pkgBuild{distro: distro, release: rel, src: src, upstream: m[1], installed: m[1] + "-" + m[3],
		seen: "MariaDB handshake: " + m[0]}, true
}

// phpBuild reads X-Powered-By from Nmap's http-headers output. Debian's PHP sends no revision ("PHP/8.2.36"): that
// case is the distribution-tag path (phpTagSource), not this one.
func phpBuild(headers string) (pkgBuild, bool) {
	m := phpPoweredBy.FindStringSubmatch(headers)
	if m == nil {
		return pkgBuild{}, false
	}
	distro, rel := releaseOf(m[3])
	if distro != "Ubuntu" {
		return pkgBuild{}, false // only Ubuntu's PHP sends its revision; anything else is not a stock package
	}
	return pkgBuild{distro: distro, release: rel, src: "php" + m[2], upstream: m[1], installed: m[1] + "-" + m[3],
		seen: "X-Powered-By: PHP/" + m[1] + "-" + m[3]}, true
}

// buildReleases names the OSV ecosystems to ask: the one the build names, or else the releases that shipped its
// upstream version (tagReleases).
func buildReleases(ctx context.Context, st *store.Store, b pkgBuild) ([]audit.OSInfo, error) {
	var ecos []string
	if b.release != "" {
		ecos = []string{b.distro + ":" + b.release}
	} else {
		rels, err := tagReleases(ctx, st, b.distro, b.src, b.upstream, false)
		if err != nil {
			return nil, err
		}
		for _, r := range rels {
			ecos = append(ecos, r.eco)
		}
	}
	var out []audit.OSInfo
	for _, e := range ecos {
		parts := strings.Split(e, ":")
		if len(parts) < 2 {
			continue
		}
		out = append(out, audit.OSInfo{ID: strings.ToLower(parts[0]), VersionID: parts[1]})
	}
	return out, nil
}

// withEpoch adds the epoch the distribution's own versions of this package carry (MariaDB is 1:10.11.19-...): the
// banner never shows it, and without it every fixed version would compare newer.
func withEpoch(ctx context.Context, st *store.Store, ecoPrefix, src, installed string) (string, error) {
	advs, err := st.OSVForPackages(ctx, ecoPrefix, []string{src})
	if err != nil {
		return "", err
	}
	for _, a := range advs {
		if i := strings.IndexByte(a.Fixed, ':'); i > 0 && debUpstream(a.Fixed) != "" {
			return a.Fixed[:i+1] + installed, nil
		}
	}
	return installed, nil
}

// buildFindings answers a service from the distribution's advisories for the package build its banner names.
// handled is false when there is no advisory data for that package and release, so upstream matching still runs.
func buildFindings(ctx context.Context, st *store.Store, s store.ServiceInfo, b pkgBuild) (out []model.Finding, handled bool, err error) {
	oses, err := buildReleases(ctx, st, b)
	if err != nil || len(oses) == 0 {
		return nil, false, err
	}
	seen := map[string]bool{}
	for _, osi := range oses {
		prefix, _ := osi.Ecosystem()
		if prefix == "" {
			continue
		}
		known, err := st.OSVForPackages(ctx, prefix, []string{b.src})
		if err != nil {
			return nil, false, err
		}
		if len(known) == 0 {
			continue // no data for this package in this release: "no matches" would only mean "no data"
		}
		installed, err := withEpoch(ctx, st, prefix, b.src, b.installed)
		if err != nil {
			return nil, false, err
		}
		f := &audit.Facts{OS: osi, Packages: []audit.Package{{Name: b.src, Version: installed, SrcName: b.src, SrcVersion: installed}}}
		vulns, stats, err := audit.MatchPackages(ctx, st, f)
		if err != nil {
			return nil, false, err
		}
		if stats.Unsupported != "" {
			continue
		}
		handled = true
		for _, fd := range packageFindings(ctx, st, s.Address, vulns) {
			fp := correlate.Fingerprint(s.Address, s.Port, s.Proto, fd.CVEs, "banner-advisory:"+fd.EngineRef)
			if seen[fp] {
				continue // two candidate releases agreeing on one advisory
			}
			seen[fp] = true
			fd.Port, fd.Proto, fd.Fingerprint = s.Port, s.Proto, fp
			fd.Engine = "banner-advisory"
			fd.Confidence = model.ConfFirm // read from a banner, not verified on the host
			fd.Synopsis = fmt.Sprintf("The service reports the package build %s (%s %s), which the distribution's advisory data lists as affected. %s",
				installed, osi.ID, osi.VersionID, fd.Synopsis)
			fd.Evidence = fmt.Sprintf("%s on %d/%s\nMatched against %s %s advisories for %s %s; fixed versions come from the distribution, so backports are honoured.\n%s",
				b.seen, s.Port, s.Proto, osi.ID, osi.VersionID, b.src, installed, fd.Evidence)
			out = append(out, fd)
		}
	}
	return out, handled, nil
}

// phpDistroFindings answers a PHP version from web detection on one port from the distribution's data: the exact
// build when Nmap's http-headers shows Ubuntu's revision, else the server's distribution tag. handled is false when
// neither applies.
func phpDistroFindings(ctx context.Context, st *store.Store, base store.ServiceInfo, version string, kb map[string]json.RawMessage) ([]model.Finding, bool, error) {
	var headers string
	if raw, ok := kb[fmt.Sprintf("Script/%d/%s/http-headers", base.Port, base.Proto)]; ok {
		_ = json.Unmarshal(raw, &headers)
	}
	if b, ok := phpBuild(headers); ok && b.upstream == version {
		fs, handled, err := buildFindings(ctx, st, base, b)
		if err != nil || handled {
			return fs, handled, err
		}
	}
	return phpTagFindings(ctx, st, base, version)
}
