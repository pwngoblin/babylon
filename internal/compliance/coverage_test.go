package compliance

import (
	"strings"
	"testing"
)

func TestCoverageCountsControlsAndSingleCheckEvidence(t *testing.T) {
	reg := Registry(map[string][]string{"pack-x": {"NIST-800-53:AC-3"}})
	cov, err := CoverageFor(NIST, reg)
	if err != nil {
		t.Fatal(err)
	}
	if len(cov.Controls) == 0 || cov.ChecksMapped == 0 {
		t.Fatalf("%+v", cov)
	}
	var ac3 *CoverageControl
	for i := range cov.Controls {
		if cov.Controls[i].ID == "AC-3" {
			ac3 = &cov.Controls[i]
		}
	}
	if ac3 == nil || len(ac3.Checks) < 2 || ac3.Title == "" {
		t.Fatalf("AC-3 should be backed by several checks and have a title: %+v", ac3)
	}
	// controls are in natural order: AC-2 before AC-12
	pos := map[string]int{}
	for i, c := range cov.Controls {
		pos[c.ID] = i
	}
	if pos["AC-2"] > pos["AC-12"] {
		t.Errorf("not in natural order: %v", pos)
	}
	if !strings.Contains(cov.Caveat, "not a percentage") {
		t.Error("the caveat must say this is not a percentage")
	}
}

func TestCoverageSeparatesChecksThatSupportOnlyOtherFrameworks(t *testing.T) {
	reg := map[string][]string{"only-pci": {"PCI-DSS-4:2.2.2"}, "both": {"NIST-800-53:AC-3", "PCI-DSS-4:7.2.1"}}
	nist, _ := CoverageFor(NIST, reg)
	if nist.ChecksMapped != 1 || len(nist.ChecksElsewhere) != 1 || nist.ChecksElsewhere[0] != "only-pci" {
		t.Fatalf("%+v", nist)
	}
	if len(nist.SingleCheck) != 1 || nist.SingleCheck[0] != "AC-3" {
		t.Fatalf("%+v", nist.SingleCheck)
	}
	if _, err := CoverageFor("cis", reg); err == nil {
		t.Error("an unknown framework must be refused")
	}
}
