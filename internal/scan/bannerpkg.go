package scan

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"babylon/internal/audit"
	"babylon/internal/correlate"
	"babylon/internal/model"
	"babylon/internal/store"
)

// A Debian or Ubuntu OpenSSH banner names the exact package build: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10" is the
// package openssh 1:9.2p1-2+deb12u10 on Debian 12. That is enough to ask the distribution's own advisories which CVEs
// apply, which is far more accurate than comparing the upstream version 9.2p1 with NVD ranges (distributions backport
// fixes without changing it). Measured on the lab, advisory matching from the banner gave exactly the same CVE set as
// a credentialed scan on all three Debian/Ubuntu hosts (14/14, 0/0, 0/0), where upstream-version matching reported
// about 40 CVEs for each.
var sshPkgBanner = regexp.MustCompile(`OpenSSH_(\d+\.\d+(?:p\d+)?)\s+(Debian|Ubuntu)-(\S+)`)

var debRelease = regexp.MustCompile(`deb(\d+)u\d+`)

// ubuntuByUpstream maps the OpenSSH upstream version Ubuntu ships to its release. It is only used to read the banner
// of a stock package; an upstream version not listed here (for example a PPA) is not matched.
var ubuntuByUpstream = map[string]string{"7.2p2": "16.04", "7.6p1": "18.04", "8.2p1": "20.04", "8.9p1": "22.04", "9.6p1": "24.04"}

// sshBannerPackage reads a Debian/Ubuntu OpenSSH banner. ok is false when the banner does not identify a stock package
// and its release unambiguously. The epoch is added back (openssh is packaged with epoch 1).
func sshBannerPackage(banner string) (osID, osVersion, installed string, ok bool) {
	m := sshPkgBanner.FindStringSubmatch(banner)
	if m == nil {
		return
	}
	upstream, distro, rev := m[1], m[2], m[3]
	switch distro {
	case "Debian":
		r := debRelease.FindStringSubmatch(rev)
		if r == nil {
			return
		}
		return "debian", r[1], "1:" + upstream + "-" + rev, true
	case "Ubuntu":
		rel, known := ubuntuByUpstream[upstream]
		if !known || !strings.Contains(rev, "ubuntu") {
			return
		}
		return "ubuntu", rel, "1:" + upstream + "-" + rev, true
	}
	return
}

// bannerAdvisoryFindings answers an SSH service from the distribution's advisories when its banner names the package.
// handled is false when it cannot (not a stock Debian/Ubuntu banner, or no advisory data for that release is
// indexed): the caller then falls back to upstream-version matching, so missing data never turns into "no CVEs".
func bannerAdvisoryFindings(ctx context.Context, st *store.Store, s store.ServiceInfo) (out []model.Finding, handled bool, err error) {
	osID, osVer, installed, ok := sshBannerPackage(s.Banner)
	if !ok {
		return nil, false, nil
	}
	f := &audit.Facts{OS: audit.OSInfo{ID: osID, VersionID: osVer},
		Packages: []audit.Package{{Name: "openssh-server", Version: installed, SrcName: "openssh", SrcVersion: installed}}}
	// Advisory data for this package and release must exist, otherwise "no matches" would just mean "no data".
	prefix, _ := f.OS.Ecosystem()
	if prefix == "" {
		return nil, false, nil
	}
	known, err := st.OSVForPackages(ctx, prefix, []string{"openssh"})
	if err != nil {
		return nil, false, err
	}
	if len(known) == 0 {
		return nil, false, nil
	}
	vulns, stats, err := audit.MatchPackages(ctx, st, f)
	if err != nil {
		return nil, false, err
	}
	if stats.Unsupported != "" {
		return nil, false, nil
	}
	for _, fd := range packageFindings(ctx, st, s.Address, vulns) {
		fd.Port, fd.Proto = s.Port, s.Proto
		fd.Fingerprint = correlate.Fingerprint(s.Address, s.Port, s.Proto, fd.CVEs, "banner-advisory:"+fd.EngineRef)
		fd.Engine = "banner-advisory"
		fd.Confidence = model.ConfFirm // read from a banner, not verified on the host
		fd.Synopsis = "The SSH banner names the package " + installed + " (" + osID + " " + osVer + "), which the distribution's advisory data lists as affected. " + fd.Synopsis
		fd.Evidence = fmt.Sprintf("SSH banner: %s\nMatched against %s advisories for openssh %s; fixed versions come from the distribution, so backports are honoured.\n%s",
			strings.TrimSpace(s.Banner), osID+" "+osVer, installed, fd.Evidence)
		out = append(out, fd)
	}
	return out, true, nil
}
