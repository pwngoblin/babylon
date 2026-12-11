package scan

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"babylon/internal/correlate"
	"babylon/internal/matcher"
	"babylon/internal/model"
	"babylon/internal/store"
)

// Side ports (#154). Some servers expose a second listener that is not the product's interface but answers with the
// product's name and version: Jenkins's TCP agent listener (port 50000 by default) replies to an HTTP request with
// "Jenkins-Agent-Protocols: ... Jenkins-Version: 2.138", which Nmap names "Jenkins httpd 2.138". Version matching then
// reported every Jenkins CVE twice, on the web UI and on the agent port: 2 x 147 findings for one server on the Vulhub
// baseline. Nessus reports them on the web UI.
//
// When the same scan matched the product at the same version on another port of the host, the side port's version
// findings that duplicate the other port's CVEs are withdrawn from this scan, and one informational finding on the
// side port says where they are. When the web UI was not seen (firewalled, not identified), the side port keeps its
// findings: it is then the only evidence.

// sidePort describes a listener that is a side channel of a product.
type sidePort struct {
	product *regexp.Regexp // Nmap product name of the side listener
	cpe     string         // vendor:product the main interface is matched as
	title   string
}

var sidePorts = []sidePort{
	// both of Nmap's Jenkins fingerprints are the agent listener: "Jenkins httpd" matches its Jenkins-Agent-Protocols
	// answer, "Jenkins TcpSlaveAgentListener" its "Unrecognized protocol" reply (nmap-service-probes)
	{regexp.MustCompile(`(?i)^jenkins (httpd|tcpslaveagentlistener)$`), "jenkins:jenkins", "Jenkins agent listener"},
}

// webMatch is one product version matched from web technology detection on a port.
type webMatch struct {
	cpe, version string
	port         int
}

// foldSidePorts withdraws a side port's duplicate version findings once the product's main interface was matched at
// the same version on another port of the host in this scan.
func foldSidePorts(ctx context.Context, st *store.Store, scanID int64, addr string, all []store.ServiceInfo, web []webMatch) error {
	type fold struct {
		side store.ServiceInfo
		main int
		sp   sidePort
	}
	var folds []fold
	for _, s := range all {
		if s.Address != addr || s.Version == "" {
			continue
		}
		for _, sp := range sidePorts {
			if !sp.product.MatchString(strings.TrimSpace(s.Product)) {
				continue
			}
			for _, w := range web {
				if w.cpe == sp.cpe && w.port != s.Port && matcher.Compare(w.version, s.Version) == 0 {
					folds = append(folds, fold{s, w.port, sp})
					break
				}
			}
		}
	}
	if len(folds) == 0 {
		return nil
	}
	rows, err := st.ListFindings(ctx, scanID, "")
	if err != nil {
		return err
	}
	for _, f := range folds {
		onMain := map[string]bool{}
		for _, r := range rows {
			if r.Address == addr && r.Port == f.main {
				for _, c := range r.CVEs {
					onMain[c] = true
				}
			}
		}
		var drop []int64
		for _, r := range rows {
			if r.Address != addr || r.Port != f.side.Port || !hasEngine(r.Engines, "cpematch") || len(r.CVEs) == 0 {
				continue
			}
			dup := true
			for _, c := range r.CVEs {
				if !onMain[c] {
					dup = false
				}
			}
			if dup {
				drop = append(drop, r.ID)
			}
		}
		if len(drop) == 0 {
			continue
		}
		if err := st.RemoveFromScan(ctx, scanID, drop); err != nil {
			return err
		}
		info := model.Finding{
			Fingerprint: correlate.Fingerprint(addr, f.side.Port, f.side.Proto, nil, "side-port:"+f.sp.cpe),
			Address:     addr, Port: f.side.Port, Proto: f.side.Proto,
			Title:    fmt.Sprintf("%s (%s %s)", f.sp.title, f.side.Product, f.side.Version),
			Family:   "Service detection",
			Severity: "info",
			Synopsis: fmt.Sprintf("This port is a side listener of the server on port %d.", f.main),
			Description: fmt.Sprintf("The listener on %d/%s answers as %s %s, the same version this scan matched on port %d. "+
				"Its %d version-based vulnerabilities are reported once, on port %d.", f.side.Port, f.side.Proto, f.side.Product, f.side.Version, f.main, len(drop), f.main),
			Remediation: "Expose the listener only to the hosts that need it.",
			Confidence:  model.ConfFirm, Detection: "version", Engine: "cpematch", EngineRef: f.sp.cpe,
			Evidence: fmt.Sprintf("Nmap: %s %s on %d/%s; web technology detection: same version on port %d", f.side.Product, f.side.Version, f.side.Port, f.side.Proto, f.main),
			Product:  f.side.Product, Version: f.side.Version,
		}
		if err := st.RecordFinding(ctx, scanID, info); err != nil {
			return err
		}
	}
	return nil
}

func hasEngine(engines []string, e string) bool {
	for _, x := range engines {
		if x == e {
			return true
		}
	}
	return false
}
