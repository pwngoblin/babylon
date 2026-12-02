package scan

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"babylon/internal/audit"
	"babylon/internal/correlate"
	"babylon/internal/model"
	"babylon/internal/store"
)

const checkLockfileAudit = "lockfile-audit"

// depAudit matches the dependencies a host's lockfiles pin against OSV (npm, PyPI, Go). A lockfile says what the
// application was built with, not proof that it is what is running, so findings are firm, not confirmed.
func depAudit(ctx context.Context, st *store.Store, scanID, assetID int64, addr string, facts *audit.Facts) error {
	if facts.Mac != nil {
		return nil
	}
	if len(facts.Deps) == 0 {
		return st.RecordCheckRun(ctx, scanID, assetID, checkLockfileAudit, "skipped", "no package-lock.json, requirements.txt, go.sum or poetry.lock found under /srv, /opt, /var/www or /usr/local")
	}
	files := map[string]bool{}
	ecos := map[string]bool{}
	for _, d := range facts.Deps {
		files[d.Source] = true
		ecos[d.Ecosystem] = true
	}
	var missing []string
	for eco := range ecos {
		if ok, err := st.HasOSVEcosystem(ctx, eco); err != nil {
			return err
		} else if !ok {
			missing = append(missing, eco)
		}
	}
	sort.Strings(missing)
	vulns, err := audit.MatchDeps(ctx, st, facts.Deps)
	if err != nil {
		return err
	}
	findings := depFindings(ctx, st, addr, vulns)
	for _, f := range findings {
		if err := st.RecordFinding(ctx, scanID, f); err != nil {
			return err
		}
	}
	reason := fmt.Sprintf("%d dependencies in %d lockfiles; %d findings", len(facts.Deps), len(files), len(findings))
	if len(missing) > 0 {
		reason += "; no OSV data indexed for " + strings.Join(missing, ", ") + " (run: babylon update-feeds --only osv): results are incomplete"
	}
	return st.RecordCheckRun(ctx, scanID, assetID, checkLockfileAudit, "ran", reason)
}

func depFindings(ctx context.Context, st *store.Store, addr string, vulns []audit.DepVuln) []model.Finding {
	var ids []string
	for _, v := range vulns {
		if v.CVE != "" {
			ids = append(ids, v.CVE)
		}
	}
	scores, _ := st.CVSSScores(ctx, ids)
	var out []model.Finding
	for _, v := range vulns {
		label := v.CVE
		var cves []string
		sev := "medium"
		var cvss *float64
		if v.CVE != "" {
			cves = []string{v.CVE}
			if s, ok := scores[v.CVE]; ok {
				cvss, sev = &s, severityFromCVSS(&s)
			}
		} else {
			label = v.Advisory
		}
		remediation := fmt.Sprintf("Update %s to %s or later in the application's dependency file, rebuild and redeploy.", v.Dep.Name, v.Fixed)
		if v.Fixed == "" {
			remediation = fmt.Sprintf("Update %s to a release that fixes %s.", v.Dep.Name, label)
		}
		out = append(out, model.Finding{
			Fingerprint: correlate.Fingerprint(addr, 0, "dep:"+v.Dep.Ecosystem+":"+v.Dep.Name, cves, "dep:"+v.Advisory),
			Address:     addr,
			Title:       fmt.Sprintf("%s: %s %s (%s dependency)", label, v.Dep.Name, v.Dep.Version, v.Dep.Ecosystem),
			Family:      "Vulnerable application dependency",
			Severity:    sev, CVSS: cvss, CVEs: cves,
			Synopsis:    fmt.Sprintf("A lockfile pins %s %s (%s), which is inside the affected range of %s.", v.Dep.Name, v.Dep.Version, v.Dep.Ecosystem, label),
			Description: strings.TrimSpace(v.Summary),
			Remediation: remediation, Solution: "VendorFix",
			Confidence: model.ConfFirm, Detection: "version", Engine: "audit", EngineRef: "osv:" + v.Advisory,
			Evidence: fmt.Sprintf("Lockfile: %s\nDependency: %s %s (%s)\nFixed in %s per %s", v.Dep.Source, v.Dep.Name, v.Dep.Version, v.Dep.Ecosystem, orNone(v.Fixed), v.Advisory),
			Product:  v.Dep.Name, Version: v.Dep.Version,
		})
	}
	return out
}

func orNone(s string) string {
	if s == "" {
		return "(no fixed version listed)"
	}
	return s
}
