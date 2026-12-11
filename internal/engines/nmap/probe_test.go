package nmap

import (
	"os"
	"slices"
	"testing"

	"babylon/internal/policy"
)

func parseProbeFile(t *testing.T, path string) map[string]ProbeResult {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m, err := ParseProbe(f)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// Both fixtures are real Nmap 7.99 output: a host behind a dropping firewall (TEST-NET-1, nothing answers) and
// loopback with nothing listening (every port refused).
func TestParseProbeRealOutput(t *testing.T) {
	walled := parseProbeFile(t, "../../../testdata/nmap/probe-filtered.xml")["192.0.2.1"]
	if walled != (ProbeResult{Filtered: 30}) || !walled.Firewalled() {
		t.Errorf("filtered host: %+v firewalled=%v", walled, walled.Firewalled())
	}
	open := parseProbeFile(t, "../../../testdata/nmap/probe-closed.xml")["127.0.0.1"]
	if open != (ProbeResult{Closed: 30}) || open.Firewalled() {
		t.Errorf("refusing host: %+v firewalled=%v", open, open.Firewalled())
	}
}

func TestFirewalledRule(t *testing.T) {
	cases := []struct {
		r    ProbeResult
		want bool
	}{
		{ProbeResult{Open: 1, Filtered: 29}, true},             // a PC serving one port, dropping the rest
		{ProbeResult{Open: 1, Closed: 1, Filtered: 28}, false}, // any RST: the host answers, keep polite pacing
		{ProbeResult{Open: 10, Filtered: 20}, false},           // too few filtered to call it a dropping firewall
		{ProbeResult{}, false},                                 // no data
	}
	for _, c := range cases {
		if got := c.r.Firewalled(); got != c.want {
			t.Errorf("%+v: got %v want %v", c.r, got, c.want)
		}
	}
}

func TestProbeArgsKeepPacingAndRateCap(t *testing.T) {
	res, err := policy.Resolve("basic", policy.Flags{Timing: policy.TimingPolite})
	if err != nil {
		t.Fatal(err)
	}
	a, err := ProbeArgs([]string{"10.0.0.5"}, "/tmp/p.xml", Opts{Timing: res.Timing, MaxRatePPS: 500, Privilege: PrivRoot})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(a, "-T2") || !hasArg(a, "--max-retries", "1") || !hasArg(a, "--max-rate", "200") || !hasArg(a, "--top-ports", "30") || !slices.Contains(a, "-sS") || slices.Contains(a, "-sV") {
		t.Errorf("probe args: %v", a)
	}
	if _, err := ProbeArgs([]string{"-oN"}, "/tmp/p.xml", Opts{Timing: res.Timing}); err == nil {
		t.Error("an option-like target must be refused")
	}
}

func TestFirewalledTimingDropsOnlyTheDelay(t *testing.T) {
	res, _ := policy.Resolve("basic", policy.Flags{Timing: policy.TimingPolite})
	ft := FirewalledTiming(res.Timing)
	a, err := ScanArgs(res, []string{"10.0.0.5"}, "/tmp/x.xml", Opts{Timing: ft, MaxRatePPS: 500, Ports: "22,80"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(a, "-T3") || slices.Contains(a, "-T2") || !hasArg(a, "--max-retries", "1") || !hasArg(a, "--max-rate", "200") || !hasArg(a, "--script-timeout", "120s") || !hasArg(a, "--initial-rtt-timeout", "500ms") {
		t.Errorf("firewalled scan args: %v", a)
	}
	fast, _ := policy.ResolveTiming(policy.TimingFastLAN)
	if ft := FirewalledTiming(fast); ft.NmapT != 4 || ft.InitRTT != "100ms" {
		t.Error("a faster profile must not be slowed down")
	}
}
