package scan

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"babylon/internal/policy"
	"babylon/internal/store"
)

// fakeNmapProbe is fakeNmap plus the firewall probe: a call with --top-ports 30 writes probeFixture ("" = exit 1).
func fakeNmapProbe(t *testing.T, probeFixture string) (logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "calls.log")
	scanFx, _ := filepath.Abs("../../testdata/nmap/tls.xml")
	sweepFx, _ := filepath.Abs("../../testdata/nmap/sweep.xml")
	probeFx := ""
	if probeFixture != "" {
		probeFx, _ = filepath.Abs(probeFixture)
	}
	script := `#!/bin/sh
echo "$@" >> "` + logPath + `"
out=""; kind=scan
case " $* " in *" -sn "*) kind=sweep ;; *" --top-ports 30 "*) kind=probe ;; esac
while [ $# -gt 0 ]; do [ "$1" = "-oX" ] && out="$2"; shift; done
case $kind in
sweep) cp "` + sweepFx + `" "$out" ;;
probe) [ -z "` + probeFx + `" ] && { echo "probe failed" >&2; exit 1; }; cp "` + probeFx + `" "$out" ;;
*) cp "` + scanFx + `" "$out" ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "nmap"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

func politeSetup(t *testing.T) (*store.Store, int64, *policy.Resolved) {
	t.Helper()
	st, id, _ := setup(t, policy.TemplateBasic)
	res, err := policy.Resolve(policy.TemplateBasic, policy.Flags{Timing: policy.TimingPolite})
	if err != nil {
		t.Fatal(err)
	}
	return st, id, res
}

func calls(t *testing.T, log string) []string {
	t.Helper()
	b, _ := os.ReadFile(log)
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

func TestPoliteScanOfFirewalledHostDropsTheDelay(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows: fake nmap is a shell script")
	}
	log := fakeNmapProbe(t, "../../testdata/nmap/probe-filtered-lab.xml")
	st, id, res := politeSetup(t)
	if sum := run(t, st, id, res); sum.Status != store.ScanCompleted {
		t.Fatalf("sum=%+v", sum)
	}
	c := calls(t, log)
	if len(c) != 3 || !strings.Contains(c[1], "--top-ports 30") || !strings.Contains(c[1], "-T2") {
		t.Fatalf("want sweep, probe, scan; got:\n%s", strings.Join(c, "\n"))
	}
	if !strings.Contains(c[2], "-T3") || strings.Contains(c[2], "-T2") || !strings.Contains(c[2], "--max-retries 1") || !strings.HasSuffix(c[2], " 10.0.0.5") {
		t.Errorf("firewalled host's scan: %s", c[2])
	}
	if rows, _ := st.ListServices(context.Background(), id); len(rows) != 1 || rows[0].Port != 443 {
		t.Errorf("results of the faster scan must be stored: %+v", rows)
	}
	cov, _ := st.ListCheckRuns(context.Background(), id)
	found := false
	for _, r := range cov {
		if r.CheckID == CheckPortscanPacing && strings.Contains(r.Reason, "30 of 30 common ports filtered") {
			found = true
		}
	}
	if !found {
		t.Errorf("no %s coverage note: %+v", CheckPortscanPacing, cov)
	}
}

func TestPoliteScanOfAnsweringHostKeepsPacing(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows: fake nmap is a shell script")
	}
	// The probe reports a refusing host (RSTs), here at a different address than the target: either way, normal pacing.
	for _, fx := range []string{"../../testdata/nmap/probe-closed.xml", ""} {
		log := fakeNmapProbe(t, fx)
		st, id, res := politeSetup(t)
		if sum := run(t, st, id, res); sum.Status != store.ScanCompleted {
			t.Fatalf("probe %q: sum=%+v", fx, sum)
		}
		c := calls(t, log)
		last := c[len(c)-1]
		if len(c) != 3 || !strings.Contains(last, "-T2") || !strings.Contains(last, "--max-retries 3") {
			t.Errorf("probe %q: the full scan must keep polite pacing:\n%s", fx, strings.Join(c, "\n"))
		}
	}
}

func TestStandardScanHasNoProbe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows: fake nmap is a shell script")
	}
	log := fakeNmapProbe(t, "../../testdata/nmap/probe-filtered-lab.xml")
	st, id, res := setup(t, policy.TemplateBasic)
	run(t, st, id, res)
	for _, c := range calls(t, log) {
		if strings.Contains(c, "--top-ports 30") {
			t.Fatalf("standard timing must not probe: %s", c)
		}
	}
}
