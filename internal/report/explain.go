package report

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"babylon/internal/group"
	"babylon/internal/store"
)

// The explain view answers two questions a reader cannot answer from a findings list: "why should I believe
// this finding, and how sure is Babylon?" and "why did a check not run on this host?". It adds no new facts: it
// reads what the scan already stored and puts it in plain words.

// FindingExplanation says how a finding was found, how sure Babylon is and why, and what would settle doubt.
type FindingExplanation struct {
	ID            int64                 `json:"id"`
	Title         string                `json:"title"`
	Host          string                `json:"host"`
	Port          int                   `json:"port,omitempty"`
	Severity      string                `json:"severity"`
	Confidence    string                `json:"confidence"`
	Why           []string              `json:"why_this_confidence"`
	Methods       []Method              `json:"found_by"`
	Evidence      []EvidenceItem        `json:"evidence"`
	AlsoSeen      []group.Corroboration `json:"also_seen,omitempty"`
	Caveats       []string              `json:"caveats,omitempty"`
	WhatWouldHelp []string              `json:"what_would_settle_it,omitempty"`
	Triage        string                `json:"triage,omitempty"`
}

type Method struct {
	Engine string `json:"engine"`
	Ref    string `json:"ref,omitempty"`
	How    string `json:"how"`
}

type EvidenceItem struct {
	Engine string `json:"engine"`
	Ref    string `json:"ref,omitempty"`
	Text   string `json:"text"`
}

// HostExplanation says what was and was not checked on a host and why.
type HostExplanation struct {
	Address  string   `json:"address"`
	OS       string   `json:"os,omitempty"`
	Services int      `json:"open_services"`
	Audit    *Audit   `json:"credentialed_audit,omitempty"`
	Ran      int      `json:"checks_ran"`
	Skipped  int      `json:"checks_skipped"`
	Errored  int      `json:"checks_errored"`
	NotRun   []NotRun `json:"not_run,omitempty"`
	Errors   []NotRun `json:"errors,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
	Findings int      `json:"findings"`
	Notes    []string `json:"notes,omitempty"`
}

// NotRun groups checks that did not run for the same reason.
type NotRun struct {
	Category string   `json:"category"` // not_applicable | no_access | no_data | safety | dependency | other
	Reason   string   `json:"reason"`
	Checks   []string `json:"checks"`
}

// ExplainFinding builds the explanation of one finding (by the id shown in reports) in a scan.
func ExplainFinding(ctx context.Context, st *store.Store, scanID, findingID int64, accuracy string) (*FindingExplanation, error) {
	r, err := Build(ctx, st, scanID, accuracy)
	if err != nil {
		return nil, err
	}
	var f *Finding
	for i := range r.Findings {
		if r.Findings[i].ID == findingID {
			f = &r.Findings[i]
		}
	}
	if f == nil {
		for _, t := range r.Triaged {
			if t.ID == findingID {
				return nil, fmt.Errorf("finding %d is hidden by a triage decision (%s: %s)", findingID, t.Status, t.Reason)
			}
		}
		return nil, fmt.Errorf("scan %d has no finding with id %d", scanID, findingID)
	}
	occ, err := st.FindingOccurrences(ctx, scanID, findingID)
	if err != nil {
		return nil, err
	}
	e := &FindingExplanation{ID: f.ID, Title: f.Title, Host: f.Host, Port: f.Port, Severity: f.Severity, Confidence: f.Confidence, AlsoSeen: f.AlsoSeen, Triage: f.TriageNote}
	engines := map[string]bool{}
	for _, o := range occ {
		engines[o.Engine] = true
		e.Methods = append(e.Methods, Method{Engine: o.Engine, Ref: o.Ref, How: describeMethod(o.Engine, o.Ref)})
		if strings.TrimSpace(o.Evidence) != "" {
			e.Evidence = append(e.Evidence, EvidenceItem{Engine: o.Engine, Ref: o.Ref, Text: o.Evidence})
		}
	}
	e.Why = confidenceWhy(f.Confidence, f.Detection, engines, len(f.AlsoSeen) > 0)
	e.Caveats, e.WhatWouldHelp = caveatsAndNext(f, engines, r)
	return e, nil
}

func describeMethod(engine, ref string) string {
	switch engine {
	case "audit":
		switch {
		case strings.HasPrefix(ref, "osv:"):
			return "Credentialed audit: the installed package version, read from the host's own package database, is older than the version a vendor advisory (" + strings.TrimPrefix(ref, "osv:") + ") says fixes it. The comparison uses the distribution's version rules, so backported fixes count."
		case strings.HasPrefix(ref, "apple:"), ref == "macos-eol":
			return "Credentialed audit: the macOS version, read from the host, is older than the Apple release that fixes the issue."
		case strings.HasPrefix(ref, "msrc:"):
			return "Credentialed audit: the Windows build and update revision, read from the host, are older than the first revision Microsoft lists as fixing the issue."
		}
		return "Credentialed audit rule " + ref + ": a setting read from the host was compared with the rule's required value."
	case "cpematch":
		return "Version match: the service's banner or fingerprint version was looked up in the NVD/CVE affected-version ranges. Nothing was sent to exploit the issue."
	case "nuclei":
		return "Nuclei template " + ref + ": a read-only request was sent and the response matched the template's conditions."
	case "native":
		return "Babylon check " + ref + ": a built-in read-only probe or passive check of data the scan had already collected."
	case "nmap":
		return "Nmap: port, service or script output."
	case "pack":
		return "Check pack " + ref + ": a declarative read-only check."
	case "":
		return ""
	}
	return engine + " " + ref
}

func confidenceWhy(conf, detection string, engines map[string]bool, corroborated bool) []string {
	var w []string
	switch detection {
	case "version":
		w = append(w, "It comes from a version number, not from observing the vulnerable behaviour.")
	case "behaviour":
		w = append(w, "It comes from observed behaviour: a probe or template saw the vulnerable response.")
	case "config":
		w = append(w, "It comes from a setting read from the host.")
	}
	switch conf {
	case "confirmed":
		switch {
		case engines["audit"]:
			w = append(w, "Confirmed: the data was read from the host itself (credentialed), so it is the host's real state.")
		case len(engines) > 1:
			w = append(w, "Confirmed: a version-based match was independently corroborated by an observation of the behaviour.")
		default:
			w = append(w, "Confirmed: the check observed the condition directly.")
		}
	case "firm":
		w = append(w, "Firm: the version matched exactly, but the vendor may have backported a fix without changing the version string (unauthenticated scans cannot tell).")
	case "tentative":
		w = append(w, "Tentative: the match is a guess. The product is known to be patched in place by distributions, or its version was not precise, so the vulnerable code may not be present.")
	}
	if corroborated {
		w = append(w, "The same issue was also seen from the network side on this host, which supports it.")
	}
	return w
}

func caveatsAndNext(f *Finding, engines map[string]bool, r *Report) (caveats, next []string) {
	if !engines["audit"] && f.Detection == "version" {
		caveats = append(caveats, "Distribution backports can fix a vulnerability without changing the version number.")
	}
	credentialed := false
	for _, h := range r.Hosts {
		if h.Address == f.Host && h.Audit != nil && h.Audit.Result == "ok" {
			credentialed = true
		}
	}
	if f.Confidence != "confirmed" && !engines["audit"] {
		if credentialed {
			next = append(next, "A credentialed audit of this host succeeded but did not confirm this finding: check whether the vulnerable package is installed (it may be a different build).")
		} else {
			next = append(next, "Run a credentialed scan (--template credentialed with --ssh-user or --winrm-user) of this host: it reads the real package version and settles backports.")
		}
	}
	if !engines["audit"] && f.Detection == "version" && len(f.CVEs) > 0 {
		next = append(next, "Check the vendor's advisory for the exact fixed build of this product and compare with what is installed.")
	}
	return
}

// ExplainHost builds the "why did a check not run" view of one host.
func ExplainHost(ctx context.Context, st *store.Store, scanID int64, address, accuracy string) (*HostExplanation, error) {
	r, err := Build(ctx, st, scanID, accuracy)
	if err != nil {
		return nil, err
	}
	var h *Host
	for i := range r.Hosts {
		if r.Hosts[i].Address == address {
			h = &r.Hosts[i]
		}
	}
	if h == nil {
		return nil, fmt.Errorf("scan %d has no live host %s", scanID, address)
	}
	runs, err := st.ListCheckRuns(ctx, scanID)
	if err != nil {
		return nil, err
	}
	e := &HostExplanation{Address: h.Address, OS: h.OS, Audit: h.Audit, Services: len(h.Services)}
	skipped, errored := map[string]*NotRun{}, map[string]*NotRun{}
	for _, c := range runs {
		if c.Address != address {
			continue
		}
		switch c.State {
		case "ran":
			e.Ran++
		case "skipped":
			e.Skipped++
			add(skipped, c.Reason, c.CheckID)
		case "error":
			e.Errored++
			add(errored, c.Reason, c.CheckID)
		}
	}
	e.NotRun, e.Errors = flatten(skipped, true), flatten(errored, false)
	for _, f := range r.Findings {
		if f.Host == address {
			e.Findings++
		}
	}
	for _, nh := range r.NoPortData {
		if nh == address {
			e.Warnings = append(e.Warnings, "no port state was recorded for this host (it answered, but a firewall may have dropped every probe): this is not a clean result")
		}
	}
	for _, d := range r.DataWarnings {
		e.Warnings = append(e.Warnings, d.Message)
	}
	for _, j := range r.Coverage.FailedJobs {
		e.Warnings = append(e.Warnings, fmt.Sprintf("job %s/%s failed: %s; results may be incomplete", j.Stage, j.Chunk, j.Error))
	}
	if h.Audit == nil {
		e.Notes = append(e.Notes, "No credentialed audit ran on this host: package versions and local settings were not read, so findings come from the network side only.")
	} else if h.Audit.Result == "failed" {
		e.Notes = append(e.Notes, "The credentialed login failed ("+h.Audit.Error+"): everything that needs host access was not checked, and missing patches are not reported.")
	}
	if e.Ran == 0 {
		e.Notes = append(e.Notes, "No check ran on this host: an empty findings list means nothing was assessed.")
	}
	return e, nil
}

func add(m map[string]*NotRun, reason, check string) {
	reason = strings.TrimSpace(reason)
	n := m[reason]
	if n == nil {
		n = &NotRun{Reason: reason, Category: categorize(reason)}
		m[reason] = n
	}
	n.Checks = append(n.Checks, check)
}

func flatten(m map[string]*NotRun, categorized bool) []NotRun {
	out := make([]NotRun, 0, len(m))
	for _, n := range m {
		sort.Strings(n.Checks)
		out = append(out, *n)
	}
	rank := map[string]int{"no_access": 0, "no_data": 1, "safety": 2, "dependency": 3, "other": 4, "not_applicable": 5}
	sort.Slice(out, func(i, j int) bool {
		if rank[out[i].Category] != rank[out[j].Category] {
			return rank[out[i].Category] < rank[out[j].Category]
		}
		return out[i].Reason < out[j].Reason
	})
	return out
}

var noServiceRe = regexp.MustCompile(`^no\s+[a-z0-9._\s-]+\s(service|result)s?\b`)

// categorize sorts a free-text skip reason into what the reader should do about it. "not_applicable" is harmless
// (the host has nothing the check could judge); "no_access" and "no_data" mean the host or the feeds could not
// be read, so the absence of a finding proves nothing.
func categorize(reason string) string {
	r := strings.ToLower(reason)
	has := func(ss ...string) bool {
		for _, s := range ss {
			if strings.Contains(r, s) {
				return true
			}
		}
		return false
	}
	switch {
	case noServiceRe.MatchString(r) && !has("data", "feed"):
		return "not_applicable"
	case has("fragile"), has("allow-active"), has("not allowed"), has("opt-in"), has("safety"):
		return "safety"
	case has("dependency"):
		return "dependency"
	case has("not readable"), has("unreadable"), has("unavailable"), has("could not be queried"), has("could not be read"), has("run the audit as root"), has("needs `sshd"), has("needs root"), has("privilege"), has("cannot access"),
		has("not collected"), has("not accessible"), has("ssh-sudo"), has("login failed"), has("no credentials"), has("commands may be restricted"):
		return "no_access"
	case has("no osv data"), has("no apple"), has("update-feeds"), has("no data indexed"), has("feed"), has("not indexed"):
		return "no_data"
	case has("nothing to check"), has("no open"), has("service absent"), has("no tls services"), has("not open"), has("script found nothing"), has("not installed"), has("wrong product"), has("not applicable"), has("no templates"),
		has("not the product"), has("no service"), has("not present"), has("does not apply"):
		return "not_applicable"
	}
	return "other"
}

// WriteExplainFinding prints a finding explanation as plain text.
func WriteExplainFinding(w io.Writer, e *FindingExplanation) {
	where := e.Host
	if e.Port != 0 {
		where = fmt.Sprintf("%s:%d", e.Host, e.Port)
	}
	fmt.Fprintf(w, "Finding %d: %s\n  %s on %s, confidence %s\n\n", e.ID, e.Title, strings.ToUpper(e.Severity), where, strings.ToUpper(e.Confidence))
	fmt.Fprintln(w, "How it was found")
	for _, m := range e.Methods {
		fmt.Fprintf(w, "  - %s\n", m.How)
	}
	fmt.Fprintln(w, "\nWhy this confidence")
	for _, s := range e.Why {
		fmt.Fprintf(w, "  - %s\n", s)
	}
	if len(e.AlsoSeen) > 0 {
		fmt.Fprintln(w, "\nAlso seen from the network")
		for _, a := range e.AlsoSeen {
			fmt.Fprintf(w, "  - port %d/%s: %s (%s)\n", a.Port, a.Proto, a.Title, a.Confidence)
		}
	}
	if len(e.Evidence) > 0 {
		fmt.Fprintln(w, "\nEvidence")
		for _, ev := range e.Evidence {
			fmt.Fprintf(w, "  [%s %s]\n", ev.Engine, ev.Ref)
			for _, l := range strings.Split(strings.TrimSpace(ev.Text), "\n") {
				fmt.Fprintf(w, "    %s\n", l)
			}
		}
	}
	if len(e.Caveats) > 0 {
		fmt.Fprintln(w, "\nCaveats")
		for _, s := range e.Caveats {
			fmt.Fprintf(w, "  - %s\n", s)
		}
	}
	if len(e.WhatWouldHelp) > 0 {
		fmt.Fprintln(w, "\nWhat would settle it")
		for _, s := range e.WhatWouldHelp {
			fmt.Fprintf(w, "  - %s\n", s)
		}
	}
	if e.Triage != "" {
		fmt.Fprintf(w, "\nTriage: %s\n", e.Triage)
	}
}

var categoryTitle = map[string]string{
	"no_access":      "Could not be assessed: the host or its data was not readable (no finding here proves nothing)",
	"no_data":        "Could not be assessed: vulnerability data is missing (run update-feeds)",
	"safety":         "Not run on purpose (safety limits: needs an opt-in flag, or the host is marked fragile)",
	"dependency":     "Not run because a check it depends on did not run",
	"other":          "Not run (other reasons)",
	"not_applicable": "Not applicable to this host (nothing for the check to judge)",
}

// WriteExplainHost prints a host explanation as plain text.
func WriteExplainHost(w io.Writer, e *HostExplanation) {
	fmt.Fprintf(w, "Host %s", e.Address)
	if e.OS != "" {
		fmt.Fprintf(w, " (%s)", e.OS)
	}
	fmt.Fprintf(w, "\n  %d open services, %d findings; checks: %d ran, %d skipped, %d errored\n", e.Services, e.Findings, e.Ran, e.Skipped, e.Errored)
	if e.Audit != nil {
		fmt.Fprintf(w, "  credentialed audit: %s", e.Audit.Result)
		if e.Audit.Error != "" {
			fmt.Fprintf(w, " (%s)", e.Audit.Error)
		}
		fmt.Fprintln(w)
	}
	for _, n := range e.Notes {
		fmt.Fprintf(w, "\n! %s\n", n)
	}
	for _, x := range e.Warnings {
		fmt.Fprintf(w, "\n! %s\n", x)
	}
	last := ""
	for _, n := range e.NotRun {
		if n.Category != last {
			fmt.Fprintf(w, "\n%s\n", categoryTitle[n.Category])
			last = n.Category
		}
		fmt.Fprintf(w, "  - %s\n      %s\n", n.Reason, strings.Join(n.Checks, ", "))
	}
	if len(e.Errors) > 0 {
		fmt.Fprintln(w, "\nChecks that failed with an error")
		for _, n := range e.Errors {
			fmt.Fprintf(w, "  - %s\n      %s\n", n.Reason, strings.Join(n.Checks, ", "))
		}
	}
}
