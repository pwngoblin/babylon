package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func sarifSample() *Report {
	cvss, epss := 9.8, 0.97
	return &Report{
		Scan: ScanInfo{ID: 7, Template: "basic", Accuracy: "normal", Targets: []string{"10.0.0.5"}},
		Findings: []Finding{
			{ID: 1, Severity: "critical", Confidence: "firm", Detection: "version", Title: "CVE-2021-41773: Apache httpd 2.4.49", Host: "10.0.0.5", Port: 80, Proto: "tcp",
				CVEs: []string{"CVE-2021-41773", "CVE-2021-42013"}, CVSS: &cvss, EPSS: &epss, KEV: true, Exploits: []string{"metasploit"},
				Synopsis: "Apache 2.4.49 is in an affected range.", Description: "Path traversal.", Remediation: "Upgrade to 2.4.51.", Evidence: "banner: Apache/2.4.49"},
			{ID: 2, Severity: "low", Confidence: "confirmed", Detection: "native", Title: "SSH Server Supports Weak Algorithms", Host: "10.0.0.5", Port: 22, Proto: "tcp"},
			{ID: 3, Severity: "medium", Confidence: "confirmed", Detection: "audit", Title: "Password ageing is not enforced", Host: "10.0.0.5"},
		},
	}
}

func TestSARIFStructureAndMapping(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, sarifSample()); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID         string         `json:"id"`
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				RuleIndex int    `json:"ruleIndex"`
				Level     string `json:"level"`
				Message   struct {
					Text string `json:"text"`
				} `json:"message"`
				Locations []struct {
					LogicalLocations []struct {
						FullyQualifiedName string `json:"fullyQualifiedName"`
					} `json:"logicalLocations"`
				} `json:"locations"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
				Properties          map[string]any    `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 || doc.Runs[0].Tool.Driver.Name != "Babylon" {
		t.Fatalf("header: %+v", doc)
	}
	run := doc.Runs[0]
	if len(run.Results) != 3 {
		t.Fatalf("results = %d, want 3", len(run.Results))
	}
	for i, res := range run.Results {
		if run.Tool.Driver.Rules[res.RuleIndex].ID != res.RuleID {
			t.Errorf("result %d: ruleIndex %d does not point at rule %q", i, res.RuleIndex, res.RuleID)
		}
		if res.Message.Text == "" || len(res.Locations) != 1 || res.PartialFingerprints["babylon/finding/v1"] == "" {
			t.Errorf("result %d incomplete: %+v", i, res)
		}
	}
	// CVE findings are keyed by the (alphabetically first) CVE; others get a stable BBL id
	if run.Results[0].RuleID != "CVE-2021-41773" || !strings.HasPrefix(run.Results[1].RuleID, "BBL-") {
		t.Errorf("rule ids: %s %s", run.Results[0].RuleID, run.Results[1].RuleID)
	}
	if got := []string{run.Results[0].Level, run.Results[1].Level, run.Results[2].Level}; got[0] != "error" || got[1] != "note" || got[2] != "warning" {
		t.Errorf("levels = %v", got)
	}
	if run.Results[0].Locations[0].LogicalLocations[0].FullyQualifiedName != "10.0.0.5:80/tcp" || run.Results[2].Locations[0].LogicalLocations[0].FullyQualifiedName != "10.0.0.5" {
		t.Errorf("locations: %+v", run.Results)
	}
	if run.Results[0].Properties["kev"] != true || run.Results[0].Properties["confidence"] != "firm" {
		t.Errorf("properties: %+v", run.Results[0].Properties)
	}
	if run.Tool.Driver.Rules[0].Properties["security-severity"] != "9.8" {
		t.Errorf("rule properties: %+v", run.Tool.Driver.Rules[0].Properties)
	}
}

func TestSARIFFingerprintsAreStableAndPerLocation(t *testing.T) {
	a := sarifFingerprint("CVE-1", "10.0.0.5:80/tcp")
	if a != sarifFingerprint("CVE-1", "10.0.0.5:80/tcp") {
		t.Error("fingerprint must be deterministic")
	}
	if a == sarifFingerprint("CVE-1", "10.0.0.6:80/tcp") || a == sarifFingerprint("CVE-2", "10.0.0.5:80/tcp") {
		t.Error("fingerprint must differ by host and by rule")
	}
}

func TestSARIFEmptyReportIsValidWithEmptyArrays(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, &Report{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"results": []`) || !strings.Contains(buf.String(), `"rules": []`) {
		t.Errorf("empty report must have [] not null:\n%s", buf.String())
	}
}
