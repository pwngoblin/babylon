package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"babylon/internal/engines/nmap"
	"babylon/internal/orchestrator"
	"babylon/internal/policy"
	"babylon/internal/runner"
	"babylon/internal/store"
)

// CheckPortscanPacing is the coverage entry that records a firewalled host's faster full scan.
const CheckPortscanPacing = "portscan-pacing"

const probeXML = "probe.xml"

// probeTimeout bounds the firewall probe: at polite pacing 30 ports with one retry take under half a minute per host.
var probeTimeout = 5 * time.Minute

// handlePortscan runs the TCP port scan for a job. With a profile that sets ProbeFirewalled, a short probe first finds
// the hosts that drop every probe; those are scanned in a separate Nmap run without the inter-probe delay (see
// nmap.ProbeResult.Firewalled), and the rest exactly as before. If the probe fails for any reason, every host gets the
// normal scan: the probe can only make a scan faster, never lose coverage.
func handlePortscan(st *store.Store, res *policy.Resolved, timeout time.Duration, nopt nmap.Opts) orchestrator.Handler {
	build := func(o nmap.Opts) func(store.Job, string) ([]string, error) {
		return func(job store.Job, xml string) ([]string, error) { return nmap.ScanArgs(res, job.Targets, xml, o) }
	}
	normal := handleNmap(st, timeout, portscanXML, build(nopt), nopt, res.Template.NSE)
	if !nopt.Timing.ProbeFirewalled {
		return normal
	}
	fopt := nopt
	fopt.Timing = nmap.FirewalledTiming(nopt.Timing)
	fast := handleNmap(st, timeout, portscanFirewalledXML, build(fopt), fopt, res.Template.NSE)

	return func(ctx context.Context, job store.Job) error {
		probed := probeFirewalled(ctx, job, nopt, min(timeout, probeTimeout))
		var rest, walled []string
		for _, t := range job.Targets {
			if r, ok := probed[t]; ok && r.Firewalled() {
				walled = append(walled, t)
			} else {
				rest = append(rest, t)
			}
		}
		if len(walled) == 0 {
			return normal(ctx, job)
		}
		for _, a := range walled {
			r := probed[a]
			if id, err := st.AssetID(ctx, a); err == nil {
				_ = st.RecordCheckRun(ctx, job.ScanID, id, CheckPortscanPacing, "ran", fmt.Sprintf(
					"host drops probes (%d of %d common ports filtered, none closed); its full port scan ran at normal pacing "+
						"(one retry, 500 ms initial timeout) instead of the %s profile's delay, under the same packet-rate cap. "+
						"A port that answers only after several retries may be missed", r.Filtered, nmap.ProbeTopPorts, nopt.Timing.Name))
			}
		}
		if len(rest) > 0 {
			j := job
			j.Targets = rest
			if err := normal(ctx, j); err != nil {
				return err
			}
		}
		j := job
		j.Targets = walled
		return fast(ctx, j)
	}
}

// probeFirewalled runs the probe and returns its per-host counts, or nil when it could not run or be read.
func probeFirewalled(ctx context.Context, job store.Job, nopt nmap.Opts, timeout time.Duration) map[string]nmap.ProbeResult {
	if job.RawDir == "" {
		return nil
	}
	xmlPath := filepath.Join(job.RawDir, probeXML)
	_ = os.Remove(xmlPath)
	args, err := nmap.ProbeArgs(job.Targets, xmlPath, nopt)
	if err != nil {
		return nil
	}
	tool, argv := nmap.Command(nopt, args)
	if _, err := runner.Run(ctx, runner.Spec{
		Tool: tool, Args: argv, Timeout: timeout,
		StdoutFile: filepath.Join(job.RawDir, "probe.stdout"), MaxStdout: 16 << 20,
	}); err != nil {
		return nil
	}
	f, err := os.Open(xmlPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	out, err := nmap.ParseProbe(f)
	if err != nil {
		return nil
	}
	return out
}
