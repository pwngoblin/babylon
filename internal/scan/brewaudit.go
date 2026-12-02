package scan

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"babylon/internal/audit"
	"babylon/internal/correlate"
	"babylon/internal/matcher"
	"babylon/internal/model"
	"babylon/internal/store"
)

const checkBrewAudit = "homebrew-audit"

// brewProducts maps Homebrew formula names whose NVD product differs from the formula name. Everything else is looked
// up by its own name and accepted only when exactly one vendor has that product in NVD (the matcher's existing rule),
// so an ambiguous name produces no finding rather than a guess.
var brewProducts = map[string][2]string{
	"node": {"nodejs", "node.js"}, "go": {"golang", "go"}, "python": {"python", "python"}, "git": {"git-scm", "git"},
	"curl": {"haxx", "curl"}, "wget": {"gnu", "wget"}, "libxml2": {"xmlsoft", "libxml2"}, "mysql": {"oracle", "mysql"},
	"postgresql": {"postgresql", "postgresql"}, "openssl": {"openssl", "openssl"}, "sqlite": {"sqlite", "sqlite"},
	"imagemagick": {"imagemagick", "imagemagick"}, "ffmpeg": {"ffmpeg", "ffmpeg"}, "nginx": {"f5", "nginx"},
	"redis": {"redis", "redis"}, "gd": {"libgd", "libgd"}, "httpd": {"apache", "http_server"}, "ruby": {"ruby-lang", "ruby"}, "php": {"php", "php"}, "rust": {"rust-lang", "rust"},
}

var brewRev = regexp.MustCompile(`_\d+$`)

// brewIdentity turns a formula name and installed version into the product and version to look up: "openssl@3" is
// openssl, and Homebrew's "_1" revision suffix is not part of the upstream version.
func brewIdentity(name, version string) (vendor, product, ver string) {
	base := name
	if i := strings.IndexByte(base, '@'); i > 0 {
		base = base[:i]
	}
	ver = brewRev.ReplaceAllString(strings.TrimSpace(version), "")
	if vp, ok := brewProducts[base]; ok {
		return vp[0], vp[1], ver
	}
	return "", base, ver
}

// brewAudit matches the Homebrew formulae a macOS audit collected against NVD ranges. There is no advisory feed for
// Homebrew (OSV has no ecosystem for it), so this is version-range matching by product name, which can go wrong in
// ways the distro-package audit cannot: a formula name is not a CPE name, and Homebrew sometimes patches a package
// without changing its version. Every finding is therefore tentative and says so.
func brewAudit(ctx context.Context, st *store.Store, scanID, assetID int64, addr string, pkgs []audit.Package) error {
	if len(pkgs) == 0 {
		return st.RecordCheckRun(ctx, scanID, assetID, checkBrewAudit, "skipped", "no Homebrew packages were collected")
	}
	matched, imprecise, ambiguous, unknown := 0, 0, 0, 0
	for _, p := range pkgs {
		vendor, product, ver := brewIdentity(p.Name, p.Version)
		if vendor == "" {
			// the formula name is the product name: accept it only when exactly one vendor has that product in NVD
			vs, err := st.VendorsForProduct(ctx, product)
			if err != nil {
				return err
			}
			if len(vs) != 1 {
				if len(vs) > 1 {
					ambiguous++
				} else {
					unknown++
				}
				continue
			}
			vendor = vs[0]
		}
		svc := matcher.Service{Address: addr, Product: product, Version: ver, OS: "macOS",
			CPEs: []string{fmt.Sprintf("cpe:/a:%s:%s:%s", vendor, product, ver)}}
		hits, stats, err := matcher.Match(ctx, st, svc)
		if err != nil {
			return err
		}
		if stats.Reason != "" && !stats.Checked {
			imprecise++
			continue
		}
		for _, h := range hits {
			if !sameBranch(p.Name, h) {
				continue
			}
			f := brewFinding(addr, p, h)
			if err := st.RecordFinding(ctx, scanID, f); err != nil {
				return err
			}
			matched++
		}
	}
	reason := fmt.Sprintf("%d Homebrew packages; %d findings (tentative: matched by product name against NVD ranges)", len(pkgs), matched)
	if imprecise > 0 {
		reason += fmt.Sprintf("; %d had no precise version", imprecise)
	}
	if ambiguous+unknown > 0 {
		reason += fmt.Sprintf("; %d not checked (%d names match several NVD vendors, %d are not in NVD under that name)", ambiguous+unknown, ambiguous, unknown)
	}
	return st.RecordCheckRun(ctx, scanID, assetID, checkBrewAudit, "ran", reason)
}

func brewFinding(addr string, p audit.Package, h matcher.Hit) model.Finding {
	f := hitToFinding(store.ServiceInfo{Address: addr, Product: p.Name}, h)
	f.Title = fmt.Sprintf("%s: Homebrew %s %s", h.CVE, p.Name, p.Version)
	f.Port, f.Proto = 0, ""
	f.Family = "Outdated package"
	f.Engine, f.EngineRef = "homebrew-audit", "brew:"+p.Name
	f.Confidence = model.ConfTentative
	f.Fingerprint = correlate.Fingerprint(addr, 0, "brew:"+p.Name, f.CVEs, "brew:"+p.Name)
	f.Synopsis = fmt.Sprintf("Homebrew formula %s %s is inside a version range NVD lists for %s (%s:%s).", p.Name, p.Version, h.CVE, h.Vendor, h.Product)
	f.Evidence = fmt.Sprintf("Installed by Homebrew: %s %s\nNVD affected range for %s:%s: %s\nNote: matched by product name; a Homebrew formula name is not a CPE name, and Homebrew may have patched this without changing the version.", p.Name, p.Version, h.Vendor, h.Product, h.Range)
	f.Remediation = fmt.Sprintf("Run `brew upgrade %s`", strings.Split(p.Name, "@")[0]+suffixAt(p.Name)) + ", then check the CVE's fixed version if the formula is already current."
	f.Product, f.Version = p.Name, p.Version
	return f
}

func suffixAt(name string) string {
	if i := strings.IndexByte(name, '@'); i > 0 {
		return name[i:]
	}
	return ""
}

var upperBound = regexp.MustCompile(`<=?\s*([0-9][^\s,]*)`)

// sameBranch applies to branch-named formulae (python@3.12, openssl@3, postgresql@16): NVD often writes one range across
// branches ("< 3.13.11"), but python 3.12 has its own fixed releases, so such a range does not say 3.12.15 is affected.
// A hit is kept only when the version that ends the range belongs to the formula's own branch. Formulae without an
// @branch are not filtered.
func sameBranch(name string, h matcher.Hit) bool {
	i := strings.IndexByte(name, '@')
	if i < 0 {
		return true
	}
	branch := name[i+1:]
	end := h.FixedIn
	if end == "" {
		if m := upperBound.FindStringSubmatch(h.Range); m != nil {
			end = m[1]
		}
	}
	if end == "" {
		return false // no upper bound: cannot tell whether this branch was fixed
	}
	return end == branch || strings.HasPrefix(end, branch+".")
}
