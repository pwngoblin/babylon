package report

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"babylon/internal/model"
)

func findingID(t *testing.T, st interface{}, r *Report, title string) int64 {
	t.Helper()
	for _, f := range r.Findings {
		if f.Title == title {
			return f.ID
		}
	}
	t.Fatalf("no finding %q", title)
	return 0
}

func TestExplainFindingSaysHowWhyAndWhatNext(t *testing.T) {
	st, id := seed(t)
	ctx := context.Background()
	r, _ := Build(ctx, st, id, "normal")
	tent, err := ExplainFinding(ctx, st, id, findingID(t, st, r, "=HYPERLINK(\"http://evil\")"), "normal")
	if err != nil {
		t.Fatal(err)
	}
	if tent.Confidence != "tentative" || len(tent.Methods) != 1 || !strings.Contains(tent.Methods[0].How, "Nuclei template b") {
		t.Fatalf("methods/confidence: %+v", tent)
	}
	why := strings.Join(tent.Why, " ")
	if !strings.Contains(why, "version number") || !strings.Contains(why, "Tentative") {
		t.Errorf("why: %q", why)
	}
	if len(tent.WhatWouldHelp) == 0 || !strings.Contains(strings.Join(tent.WhatWouldHelp, " "), "credentialed scan") {
		t.Errorf("a tentative finding must say how to settle it: %+v", tent.WhatWouldHelp)
	}
	conf, _ := ExplainFinding(ctx, st, id, findingID(t, st, r, "Critical bug"), "normal")
	if len(conf.Evidence) != 1 || !strings.Contains(conf.Evidence[0].Text, "proof") {
		t.Errorf("evidence: %+v", conf.Evidence)
	}
	if len(conf.WhatWouldHelp) != 0 && conf.Confidence == "confirmed" && conf.Methods[0].Engine != "audit" {
		// a confirmed network finding still suggests nothing to settle
		if strings.Contains(strings.Join(conf.WhatWouldHelp, " "), "credentialed") {
			t.Errorf("confirmed finding told to confirm itself: %+v", conf.WhatWouldHelp)
		}
	}
	if _, err := ExplainFinding(ctx, st, id, 99999, "normal"); err == nil {
		t.Error("unknown finding id accepted")
	}
	var b bytes.Buffer
	WriteExplainFinding(&b, tent)
	for _, want := range []string{"How it was found", "Why this confidence", "What would settle it"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("text output lacks %q:\n%s", want, b.String())
		}
	}
}

func TestExplainAuditFindingIsConfirmedFromTheHost(t *testing.T) {
	st, id := seed(t)
	ctx := context.Background()
	st.RecordFinding(ctx, id, model.Finding{Fingerprint: "p", Address: "10.0.0.5", Title: "CVE-2026-1: openssl 1.0", Severity: "high", Confidence: model.ConfConfirmed,
		Detection: "version", Engine: "audit", EngineRef: "osv:USN-1", Evidence: "Installed openssl 1.0"})
	r, _ := Build(ctx, st, id, "normal")
	e, err := ExplainFinding(ctx, st, id, findingID(t, st, r, "CVE-2026-1: openssl 1.0"), "normal")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e.Methods[0].How, "USN-1") || !strings.Contains(strings.Join(e.Why, " "), "credentialed") {
		t.Errorf("%+v", e)
	}
}

func TestExplainHostGroupsSkipsByWhatTheyMean(t *testing.T) {
	st, id := seed(t)
	ctx := context.Background()
	for _, c := range []struct{ id, state, reason string }{
		{"ssh-package-audit", "ran", ""},
		{"FW-001", "skipped", "no firewall tool could be queried (needs root, or none installed)"},
		{"KERN-001", "skipped", "no firewall tool could be queried (needs root, or none installed)"},
		{"memcached-udp", "skipped", "no open memcached service"},
		{"docker-api", "skipped", "host is marked fragile: no active probes"},
		{"macos-patch-audit", "skipped", "no Apple data indexed (run: babylon update-feeds --only apple)"},
		{"b", "skipped", "dependency a did not run"},
		{"smb-guest", "error", "dial tcp: i/o timeout"},
	} {
		st.RecordCheckRun(ctx, id, 1, c.id, c.state, c.reason)
	}
	e, err := ExplainHost(ctx, st, id, "10.0.0.5", "normal")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, n := range e.NotRun {
		got[n.Category] = append(got[n.Category], n.Checks...)
	}
	if strings.Join(got["no_access"], ",") != "FW-001,KERN-001" || strings.Join(got["not_applicable"], ",") != "memcached-udp,redis-unauth" ||
		strings.Join(got["safety"], ",") != "docker-api" || strings.Join(got["no_data"], ",") != "macos-patch-audit" || strings.Join(got["dependency"], ",") != "b" {
		t.Errorf("categories: %v", got)
	}
	if len(e.Errors) != 1 || e.Errors[0].Checks[0] != "smb-guest" || e.Errored != 1 {
		t.Errorf("errors: %+v", e.Errors)
	}
	// no_access comes before not_applicable: the reader sees what matters first
	if e.NotRun[0].Category != "no_access" || e.NotRun[len(e.NotRun)-1].Category != "not_applicable" {
		t.Errorf("order: %+v", e.NotRun)
	}
	if len(e.Notes) == 0 || !strings.Contains(strings.Join(e.Notes, " "), "No credentialed audit") {
		t.Errorf("a host without an audit must say so: %v", e.Notes)
	}
	if _, err := ExplainHost(ctx, st, id, "10.9.9.9", "normal"); err == nil {
		t.Error("unknown host accepted")
	}
	var b bytes.Buffer
	WriteExplainHost(&b, e)
	if !strings.Contains(b.String(), "proves nothing") || !strings.Contains(b.String(), "Not applicable") {
		t.Errorf("text:\n%s", b.String())
	}
}

func TestCategorizeNoServiceReasons(t *testing.T) {
	for r, want := range map[string]string{
		"no SMB security-mode result": "not_applicable", "no telnet service": "not_applicable",
		"WinRM HTTP port 5985 not open": "not_applicable", "systemd unit list unavailable": "no_access",
		"no Apple data indexed (run: babylon update-feeds --only apple)": "no_data",
	} {
		if got := categorize(r); got != want {
			t.Errorf("%q: %s, want %s", r, got, want)
		}
	}
}
