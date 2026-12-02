package compliance

import (
	"fmt"
	"sort"
	"strings"
)

// CoverageControl is one control that at least one check supports.
type CoverageControl struct {
	ID     string   `json:"id"`
	Title  string   `json:"title,omitempty"`
	Checks []string `json:"checks"`
}

// Coverage answers "what can Babylon assess for this framework at all?", independent of any scan. It counts controls
// that have at least one supporting check. It deliberately does not give a percentage of the framework: that would
// need the framework's full control catalogue, and a 'coverage' number from a partial list would overstate it.
type Coverage struct {
	Framework string            `json:"framework"`
	Title     string            `json:"title"`
	Controls  []CoverageControl `json:"controls"`
	// ChecksMapped is how many checks support at least one control here; ChecksElsewhere supports other frameworks only.
	ChecksMapped    int      `json:"checks_mapped"`
	ChecksElsewhere []string `json:"checks_other_frameworks_only,omitempty"`
	// SingleCheck lists controls backed by exactly one check: the thinnest evidence.
	SingleCheck []string `json:"single_check_controls,omitempty"`
	Caveat      string   `json:"caveat"`
}

// CoverageFor builds the coverage view for a framework from a registry (see DefaultRegistry).
func CoverageFor(framework string, registry map[string][]string) (*Coverage, error) {
	pfx, ok := prefix[framework]
	if !ok {
		return nil, fmt.Errorf("unknown compliance framework %q (use %v)", framework, Frameworks())
	}
	byControl := map[string]map[string]bool{}
	mapped := map[string]bool{}
	var elsewhere []string
	for check, controls := range registry {
		here := false
		for _, c := range controls {
			if !strings.HasPrefix(c, pfx) {
				continue
			}
			here = true
			id := strings.TrimPrefix(c, pfx)
			if byControl[id] == nil {
				byControl[id] = map[string]bool{}
			}
			byControl[id][check] = true
		}
		if here {
			mapped[check] = true
		} else if len(controls) > 0 {
			elsewhere = append(elsewhere, check)
		}
	}
	cov := &Coverage{Framework: framework, Title: FrameworkTitle(framework), ChecksMapped: len(mapped),
		Caveat: "Counts controls with at least one mapped check; it is not a percentage of the framework and not an assessment. " +
			"The mapping is Babylon's own approximation."}
	ids := make([]string, 0, len(byControl))
	for id := range byControl {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return naturalLess(ids[i], ids[j]) })
	for _, id := range ids {
		checks := make([]string, 0, len(byControl[id]))
		for c := range byControl[id] {
			checks = append(checks, c)
		}
		sort.Strings(checks)
		cov.Controls = append(cov.Controls, CoverageControl{ID: id, Title: titles[pfx+id], Checks: checks})
		if len(checks) == 1 {
			cov.SingleCheck = append(cov.SingleCheck, id)
		}
	}
	sort.Strings(elsewhere)
	cov.ChecksElsewhere = elsewhere
	return cov, nil
}
