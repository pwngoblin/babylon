// Package nessusimport reads a .nessus (NessusClientData_v2) export into Babylon as a completed scan, so scan history
// from another tool can be browsed, exported and diffed next to native scans. The result is marked as imported
// (template "imported", engine "nessus-import"; the database restricts detection to behaviour/version/config, so these are stored as "config", which keeps them out of the version-match caveats): Babylon did not produce or verify these findings
// and never matches or audits anything from them. The file is untrusted input: size-capped, parsed with encoding/xml
// (no external entities or DTD processing), evidence redacted and truncated like native evidence.
package nessusimport

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"babylon/internal/correlate"
	"babylon/internal/model"
	"babylon/internal/store"
)

// MaxFileBytes bounds how much of a file is read.
const MaxFileBytes = 512 << 20

const (
	maxEvidence = 8192
	maxText     = 16384
)

type nessusFile struct {
	XMLName xml.Name `xml:"NessusClientData_v2"`
	Report  struct {
		Name  string `xml:"name,attr"`
		Hosts []struct {
			Name  string `xml:"name,attr"`
			Props []struct {
				Name  string `xml:"name,attr"`
				Value string `xml:",chardata"`
			} `xml:"HostProperties>tag"`
			Items []item `xml:"ReportItem"`
		} `xml:"ReportHost"`
	} `xml:"Report"`
}

type item struct {
	Port        int      `xml:"port,attr"`
	Protocol    string   `xml:"protocol,attr"`
	Severity    int      `xml:"severity,attr"`
	PluginID    int      `xml:"pluginID,attr"`
	PluginName  string   `xml:"pluginName,attr"`
	Family      string   `xml:"pluginFamily,attr"`
	CVSS3       string   `xml:"cvss3_base_score"`
	CVSS2       string   `xml:"cvss_base_score"`
	Description string   `xml:"description"`
	Synopsis    string   `xml:"synopsis"`
	Solution    string   `xml:"solution"`
	Output      string   `xml:"plugin_output"`
	CVEs        []string `xml:"cve"`
}

var severityNames = []string{"info", "low", "medium", "high", "critical"}

// Result says what was imported.
type Result struct {
	ScanID   int64
	Hosts    int
	Findings int
}

// Import reads r and stores it as a completed scan named name (empty: the report name from the file).
func Import(ctx context.Context, st *store.Store, r io.Reader, name string) (Result, error) {
	nf, err := decode(r)
	if err != nil {
		return Result{}, err
	}
	if name == "" {
		name = nf.Report.Name
	}
	if name == "" {
		name = "imported .nessus"
	}
	type host struct {
		addr, fqdn string
		items      []item
	}
	var hosts []host
	var targets []string
	for _, h := range nf.Report.Hosts {
		addr, fqdn := h.Name, ""
		for _, p := range h.Props {
			switch p.Name {
			case "host-ip":
				if v := strings.TrimSpace(p.Value); v != "" {
					addr = v
				}
			case "host-fqdn":
				fqdn = strings.TrimSpace(p.Value)
			}
		}
		addr = strings.TrimSpace(addr)
		if addr == "" {
			continue
		}
		hosts = append(hosts, host{addr, fqdn, h.Items})
		targets = append(targets, addr)
	}
	if len(hosts) == 0 {
		return Result{}, errors.New("the file has no usable hosts")
	}

	id, err := st.CreateScan(ctx, name, "imported", targets, map[string]any{"imported": "nessus"})
	if err != nil {
		return Result{}, err
	}
	if err := st.SetScanStatus(ctx, id, store.ScanRunning); err != nil {
		return Result{ScanID: id}, err
	}
	res := Result{ScanID: id}
	for _, h := range hosts {
		mh := model.Host{Address: h.addr, State: "up", Reason: "imported"}
		if h.fqdn != "" {
			mh.Hostnames = []string{h.fqdn}
		}
		if err := st.IngestHost(ctx, id, mh); err != nil {
			return res, err
		}
		res.Hosts++
		for _, it := range h.items {
			f, ok := finding(h.addr, it)
			if !ok {
				continue
			}
			if err := st.RecordFinding(ctx, id, f); err != nil {
				return res, err
			}
			res.Findings++
		}
	}
	return res, st.SetScanStatus(ctx, id, store.ScanCompleted)
}

// decode parses the file (no store involved, so it can be fuzzed cheaply).
func decode(r io.Reader) (*nessusFile, error) {
	var nf nessusFile
	dec := xml.NewDecoder(io.LimitReader(r, MaxFileBytes+1))
	dec.Strict = true
	if err := dec.Decode(&nf); err != nil {
		return nil, fmt.Errorf("not a valid .nessus (NessusClientData_v2) file: %w", err)
	}
	if len(nf.Report.Hosts) == 0 {
		return nil, errors.New("the file has no hosts")
	}
	return &nf, nil
}

func finding(addr string, it item) (model.Finding, bool) {
	title := strings.TrimSpace(it.PluginName)
	if title == "" {
		return model.Finding{}, false
	}
	sev := "info"
	if it.Severity >= 0 && it.Severity < len(severityNames) {
		sev = severityNames[it.Severity]
	}
	proto := strings.ToLower(it.Protocol)
	if it.Port == 0 {
		proto = ""
	}
	var cves []string
	for _, c := range it.CVEs {
		if c = strings.ToUpper(strings.TrimSpace(c)); strings.HasPrefix(c, "CVE-") {
			cves = append(cves, c)
		}
	}
	f := model.Finding{
		Address: addr, Port: it.Port, Proto: proto,
		Title: correlate.Truncate(title, 300), Family: correlate.Truncate(strings.TrimSpace(it.Family), 200), Severity: sev,
		CVEs:        cves,
		Synopsis:    correlate.Truncate(strings.TrimSpace(it.Synopsis), maxText),
		Description: correlate.Truncate(strings.TrimSpace(it.Description), maxText),
		Remediation: correlate.Truncate(strings.TrimSpace(it.Solution), maxText),
		Confidence:  model.ConfFirm, Detection: "config", Engine: "nessus-import", EngineRef: strconv.Itoa(it.PluginID),
		Evidence: correlate.Truncate(correlate.Redact(strings.TrimSpace(it.Output)), maxEvidence),
	}
	for _, s := range []string{it.CVSS3, it.CVSS2} {
		if v, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil && v >= 0 && v <= 10 {
			f.CVSS = &v
			break
		}
	}
	// Identity is the plugin and its title, not the CVE set: native findings collapse by CVE, but an imported file is
	// kept as it was (one item per plugin per port), so two items that happen to share a CVE (for example one per
	// package) must stay two findings.
	f.Fingerprint = correlate.Fingerprint(addr, it.Port, proto, nil, correlate.CheckKey("nessus-import", strconv.Itoa(it.PluginID)+"|"+title))
	return f, true
}
