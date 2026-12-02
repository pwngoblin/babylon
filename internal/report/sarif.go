package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// WriteSARIF writes the report as SARIF 2.1.0 so findings can be read by SARIF viewers and CI tooling.
//
// Mapping: one rule per distinct finding kind (the CVE id when a finding has one, otherwise a stable BBL-<n> id from the
// title); one result per finding; the network location (host:port/proto) goes in a logical location because a network
// scan has no source file. Severity maps to the SARIF level (critical/high = error, medium = warning, otherwise note).
// The confidence, KEV flag, EPSS and exploit availability travel as result properties.
func WriteSARIF(w io.Writer, r *Report) error {
	type msg struct {
		Text string `json:"text"`
	}
	type rule struct {
		ID               string         `json:"id"`
		Name             string         `json:"name,omitempty"`
		ShortDescription msg            `json:"shortDescription"`
		FullDescription  *msg           `json:"fullDescription,omitempty"`
		Help             *msg           `json:"help,omitempty"`
		Properties       map[string]any `json:"properties,omitempty"`
	}
	type logicalLocation struct {
		Name               string `json:"name"`
		FullyQualifiedName string `json:"fullyQualifiedName"`
		Kind               string `json:"kind"`
	}
	type location struct {
		LogicalLocations []logicalLocation `json:"logicalLocations"`
	}
	type result struct {
		RuleID              string            `json:"ruleId"`
		RuleIndex           int               `json:"ruleIndex"`
		Level               string            `json:"level"`
		Message             msg               `json:"message"`
		Locations           []location        `json:"locations"`
		PartialFingerprints map[string]string `json:"partialFingerprints"`
		Properties          map[string]any    `json:"properties"`
	}

	var rules []rule
	ruleIdx := map[string]int{}
	var results []result
	for _, f := range r.Findings {
		id := sarifRuleID(f)
		idx, ok := ruleIdx[id]
		if !ok {
			idx = len(rules)
			ruleIdx[id] = idx
			ru := rule{ID: id, Name: f.Title, ShortDescription: msg{Text: firstNonEmpty(f.Title, id)}}
			if f.Description != "" {
				ru.FullDescription = &msg{Text: f.Description}
			}
			if f.Remediation != "" {
				ru.Help = &msg{Text: f.Remediation}
			}
			if f.CVSS != nil {
				// GitHub-style severity score; harmless to other readers
				ru.Properties = map[string]any{"security-severity": strconv.FormatFloat(*f.CVSS, 'f', 1, 64)}
			}
			rules = append(rules, ru)
		}
		where := f.Host
		if f.Port != 0 {
			where = fmt.Sprintf("%s:%d/%s", f.Host, f.Port, firstNonEmpty(f.Proto, "tcp"))
		}
		props := map[string]any{
			"severity":   f.Severity,
			"confidence": f.Confidence,
			"detection":  f.Detection,
			"kev":        f.KEV,
			"findingId":  f.ID,
		}
		if len(f.CVEs) > 0 {
			props["cves"] = f.CVEs
		}
		if f.EPSS != nil {
			props["epss"] = *f.EPSS
		}
		if len(f.Exploits) > 0 {
			props["publicExploits"] = f.Exploits
		}
		if f.Evidence != "" {
			props["evidence"] = f.Evidence
		}
		text := firstNonEmpty(f.Synopsis, f.Title)
		results = append(results, result{
			RuleID: id, RuleIndex: idx, Level: sarifLevel(f.Severity),
			Message:   msg{Text: text},
			Locations: []location{{LogicalLocations: []logicalLocation{{Name: where, FullyQualifiedName: where, Kind: "resource"}}}},
			// stable across scans of the same target: lets a consumer match a result to the same issue next time
			PartialFingerprints: map[string]string{"babylon/finding/v1": sarifFingerprint(id, where)},
			Properties:          props,
		})
	}
	if rules == nil {
		rules = []rule{}
	}
	if results == nil {
		results = []result{}
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name": "Babylon", "informationUri": "https://github.com/pwngoblin/babylon", "rules": rules,
			}},
			"results": results,
			"properties": map[string]any{
				"scanId": r.Scan.ID, "template": r.Scan.Template, "accuracy": r.Scan.Accuracy, "targets": r.Scan.Targets,
			},
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func sarifRuleID(f Finding) string {
	if len(f.CVEs) > 0 {
		cves := append([]string(nil), f.CVEs...)
		sort.Strings(cves)
		return cves[0]
	}
	return fmt.Sprintf("BBL-%d", NessusPluginID(f.Title))
}

func sarifLevel(sev string) string {
	switch strings.ToLower(sev) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	}
	return "note"
}

func sarifFingerprint(ruleID, where string) string {
	h := sha256.Sum256([]byte(ruleID + "|" + where))
	return hex.EncodeToString(h[:16])
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}
