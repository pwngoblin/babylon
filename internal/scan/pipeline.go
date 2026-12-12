// Package scan assembles orchestrator stages for a resolved policy: it is the
// glue between templates, engines and the store.
package scan

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"babylon/internal/engines/nmap"
	berr "babylon/internal/errors"
	"babylon/internal/model"
	"babylon/internal/orchestrator"
	"babylon/internal/policy"
	"babylon/internal/runner"
	"babylon/internal/store"
)

// Stage and resource-class names.
const (
	StageSweep    = "sweep"
	StagePortscan = "portscan"
	StageUDP      = "udpscan"

	ClassNmap = "nmap"
)

// Options configure stage construction.
type Options struct {
	Privilege    nmap.Privilege
	SweepChunk   uint64        // addresses per sweep job (default 1024)
	ScanChunk    uint64        // hosts per port-scan job (default 128)
	SweepTimeout time.Duration // per job (default 15m)
	ScanTimeout  time.Duration // per job (default 3h)
	HostTimeout  time.Duration // nmap --host-timeout (default 30m)

	Ports         string        // overrides the template's port list (validated)
	NucleiDir     string        // nuclei-templates root; "" disables Nuclei stages
	PackDir       string        // user check packs (*.yaml); "" or missing means built-in packs only
	NucleiRate    int           // requests/second (default 100)
	NucleiTimeout time.Duration // per job (default 45m)

	timingHostTimeout time.Duration // set from the timing profile

	DBAudit  *DBAuditConfig  // database credentials (PostgreSQL, MySQL/MariaDB, MongoDB, SQL Server, Oracle; in memory only); nil disables it
	WinAudit *WinAuditConfig // WinRM credentials for Windows hosts (in memory only); nil disables it
	Audit    *AuditConfig    // credentials for the credentialed stage (in memory only); nil disables it
}

func (o *Options) defaults() {
	if o.SweepChunk == 0 {
		o.SweepChunk = 1024
	}
	if o.ScanChunk == 0 {
		// Small chunks: Nmap reports a host only when its whole group finishes, so one
		// slow or tarpit host in a big chunk hides everyone else's results and stalls the scan.
		o.ScanChunk = 16
	}
	if o.SweepTimeout == 0 {
		o.SweepTimeout = 15 * time.Minute
	}
	if o.ScanTimeout == 0 {
		o.ScanTimeout = 3 * time.Hour
	}
	if o.HostTimeout == 0 {
		o.HostTimeout = 30 * time.Minute
		if o.timingHostTimeout > 0 {
			o.HostTimeout = o.timingHostTimeout
		}
	}
	if o.NucleiRate == 0 {
		o.NucleiRate = 100
	}
	if o.NucleiTimeout == 0 {
		o.NucleiTimeout = 45 * time.Minute
	}
}

// Stages returns the stages implemented for the resolved template. Stages for
// engines not yet built (Nuclei, native checks, CPE matching, audit) are added
// here as they land.
func Stages(res *policy.Resolved, st *store.Store, opt Options) []orchestrator.Stage {
	stages, err := buildStages(res, st, opt)
	if err != nil {
		// Only possible if a built-in check is mis-declared; fail loudly in tests/dev.
		panic("scan: invalid built-in stage configuration: " + err.Error())
	}
	return stages
}

func buildStages(res *policy.Resolved, st *store.Store, opt Options) ([]orchestrator.Stage, error) {
	opt.timingHostTimeout = res.Timing.HostTimeout
	if opt.NucleiRate == 0 {
		opt.NucleiRate = res.Timing.NucleiRate // the profile sets the rate unless explicitly overridden
	}
	opt.defaults()
	nopt := nmap.Opts{Timing: res.Timing, Privilege: opt.Privilege, MaxRatePPS: res.Template.MaxRatePPS, HostTimeout: opt.HostTimeout, Ports: opt.Ports, AssumeUp: res.Flags.AssumeUp}

	stages := []orchestrator.Stage{{
		Name:  StageSweep,
		Class: ClassNmap,
		Plan:  planSweep(opt.SweepChunk),
		Handle: handleNmap(st, opt.SweepTimeout, "sweep.xml", func(job store.Job, xml string) ([]string, error) {
			return nmap.SweepArgs(job.Targets, xml, nopt)
		}, nopt, false),
	}}

	if res.Template.Ports != "" {
		stages = append(stages, orchestrator.Stage{
			Name:      StagePortscan,
			Class:     ClassNmap,
			DependsOn: []string{StageSweep},
			Plan:      planPortscan(st, opt.ScanChunk),
			Handle:    handlePortscan(st, res, opt.ScanTimeout, nopt),
		})
	}
	if res.Template.UDPTop > 0 {
		stages = append(stages, orchestrator.Stage{
			Name:      StageUDP,
			Class:     ClassNmap,
			DependsOn: []string{StageSweep},
			Plan: func(ctx context.Context, sc store.Scan) ([]store.JobSpec, error) {
				if !opt.Privilege.Raw() {
					// Record why, per host, so the report shows UDP was not covered.
					live, _ := st.LiveHosts(ctx, sc.ID)
					for _, h := range live {
						if id, err := st.AssetID(ctx, h); err == nil {
							_ = st.RecordCheckRun(ctx, sc.ID, id, "udp-scan", "skipped", "UDP scanning needs root or sudo (use --sudo or run as root)")
						}
					}
					return nil, nil
				}
				return planPortscan(st, opt.ScanChunk)(ctx, sc)
			},
			Handle: handleNmap(st, opt.ScanTimeout, "udp.xml", func(job store.Job, xml string) ([]string, error) {
				return nmap.UDPArgs(res, job.Targets, xml, nopt)
			}, nopt, false),
		})
	}
	if res.Template.Nuclei && res.Template.Ports != "" && opt.NucleiDir != "" {
		stages = append(stages, newNucleiRuntime(st, res, opt).stages()...)
	}
	if res.Template.CPEMatch && res.Template.Ports != "" {
		var deps []string
		if res.Template.Nuclei && opt.NucleiDir != "" {
			deps = append(deps, StageNucleiDetect) // web versions found by detection feed the matcher
		}
		stages = append(stages, cpeMatchStage(st, deps...))
		if res.Template.Nuclei && opt.NucleiDir != "" {
			stages = append(stages, cpeMatchWebStage(st)) // versions Nuclei learns in its scan phase
		}
	}
	if res.Native.Enabled && res.Template.Ports != "" {
		var udpDeps []string
		if res.Template.UDPTop > 0 {
			udpDeps = append(udpDeps, StageUDP) // UDP script output feeds the DNS/SNMP/NTP checks
		}
		ns, err := nativeStage(st, res, opt.PackDir, udpDeps...)
		if err != nil {
			return nil, err
		}
		stages = append(stages, ns)
	}
	if res.Template.Audit && res.Template.Ports != "" && opt.Audit != nil {
		deps := []string{StagePortscan}
		if res.Template.CPEMatch {
			deps = append(deps, StageCPEMatch) // banner guesses must exist before the audit can supersede them
		}
		stages = append(stages, auditStage(st, opt.Audit, deps))
	}
	if res.Template.Audit && res.Template.Ports != "" && opt.DBAudit != nil {
		stages = append(stages, dbAuditStage(st, opt.DBAudit, []string{StagePortscan}))
	}
	if res.Template.Audit && res.Template.Ports != "" && opt.WinAudit != nil {
		deps := []string{StagePortscan}
		if res.Template.CPEMatch {
			deps = append(deps, StageCPEMatch)
		}
		stages = append(stages, winAuditStage(st, opt.WinAudit, deps))
	}
	return stages, nil
}

func planSweep(chunk uint64) orchestrator.PlanFunc {
	return func(_ context.Context, sc store.Scan) ([]store.JobSpec, error) {
		prefixes, err := parsePrefixes(sc.Targets)
		if err != nil {
			return nil, err
		}
		return specs("nmap", prefixes, chunk)
	}
}

func planPortscan(st *store.Store, chunk uint64) orchestrator.PlanFunc {
	return func(ctx context.Context, sc store.Scan) ([]store.JobSpec, error) {
		live, err := st.LiveHosts(ctx, sc.ID)
		if err != nil {
			return nil, err
		}
		prefixes, err := parsePrefixes(live)
		if err != nil {
			return nil, err
		}
		return specs("nmap", prefixes, chunk)
	}
}

func specs(engine string, prefixes []netip.Prefix, chunk uint64) ([]store.JobSpec, error) {
	chunks, err := orchestrator.ChunkTargets(prefixes, chunk)
	if err != nil {
		return nil, err
	}
	out := make([]store.JobSpec, len(chunks))
	for i, c := range chunks {
		out[i] = store.JobSpec{Engine: engine, ChunkKey: fmt.Sprintf("%05d", i), Targets: c}
	}
	return out, nil
}

func parsePrefixes(in []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(in))
	for _, s := range in {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("bad target %q", s)
		}
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

const (
	portscanXML           = "scan.xml"
	portscanFirewalledXML = "scan-firewalled.xml"
)

// retryInstantEmpty, instantEmptyLimit and instantEmptyPause are variables so a test can shorten them.
var (
	retryInstantEmpty = true
	instantEmptyLimit = 3 * time.Second
	instantEmptyPause = 2 * time.Second
)

// handleNmap returns a handler that runs Nmap for a job and ingests its XML.
// Partial XML from a killed scan is still ingested before the failure is
// reported, so retries only add to what was learned.
func handleNmap(st *store.Store, timeout time.Duration, xmlName string, build func(store.Job, string) ([]string, error), nopt nmap.Opts, rescue bool) orchestrator.Handler {
	return func(ctx context.Context, job store.Job) error {
		dir := job.RawDir
		if dir == "" {
			return orchestrator.Permanent(errors.New("job has no raw output directory"))
		}
		xmlPath := filepath.Join(dir, xmlName)

		var found bool
		var ingestErr error
		for attempt := 0; ; attempt++ {
			_ = os.Remove(xmlPath) // never ingest a stale file from a previous attempt

			args, err := build(job, xmlPath)
			if err != nil {
				return orchestrator.Permanent(err)
			}
			tool, argv := nmap.Command(nopt, args)
			started := time.Now()
			_, runErr := runner.Run(ctx, runner.Spec{
				Tool: tool, Args: argv, Timeout: timeout,
				StdoutFile: filepath.Join(dir, strings.TrimSuffix(xmlName, ".xml")+".stdout"), MaxStdout: 256 << 20,
			})
			if errors.Is(runErr, berr.ErrToolMissing) {
				return orchestrator.Permanent(runErr)
			}
			if runErr != nil && nopt.Privilege == nmap.PrivSudo && sudoNeedsPassword(runErr) {
				return orchestrator.Permanent(fmt.Errorf("sudo requires a password; run `sudo -v` first or configure passwordless sudo for nmap: %w", runErr))
			}

			var hosts int
			found, hosts, ingestErr = ingestXML(ctx, st, job.ScanID, xmlPath)
			if runErr != nil {
				return runErr
			}
			// A port scan that "succeeds" in well under a second without reporting any host did not time out
			// against a firewall; every connect failed at once (seen on a real host whose ARP entry was missing).
			// Try once more before the empty result is recorded. A genuinely filtered host takes far longer than
			// this, so it is not slowed down.
			if retryInstantEmpty && (xmlName == portscanXML || xmlName == portscanFirewalledXML) && attempt == 0 && found && ingestErr == nil && hosts == 0 && time.Since(started) < instantEmptyLimit {
				select {
				case <-time.After(instantEmptyPause):
					continue
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			break
		}
		if !found {
			return errors.New("nmap finished but wrote no XML output")
		}
		if rescue && ingestErr == nil {
			rescueScripts(ctx, st, job, xmlPath, nopt, timeout)
			identifyUnnamed(ctx, st, job, xmlPath, nopt, timeout)
		}
		return ingestErr
	}
}

func sudoNeedsPassword(err error) bool {
	var tf *berr.ToolFailed
	return errors.As(err, &tf) && strings.Contains(strings.ToLower(tf.StderrTail), "password")
}

// ingestXML parses and stores a result file. found is false when the file does
// not exist.
func ingestXML(ctx context.Context, st *store.Store, scanID int64, path string) (found bool, hosts int, err error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, 0, nil
		}
		return false, 0, err
	}
	defer f.Close()
	stats, err := nmap.Parse(f, func(h model.Host) error { hosts++; return st.IngestHost(ctx, scanID, h) })
	if err == nil && len(stats.TimedOut) > 0 {
		err = fmt.Errorf("nmap gave up on %s at its host timeout and kept none of its results: scan fewer ports per run, "+
			"use a slower timing profile, or raise the host timeout", strings.Join(stats.TimedOut, ", "))
	}
	return true, hosts, err
}

// rescueScripts re-runs, once, the service scripts whose output is missing for a service that is open (see
// nmap.PlanRescue for why), and stores only the script output it gets back: the service identification of the first
// scan stays authoritative. It never fails the job: the first scan's results are already stored.
func rescueScripts(ctx context.Context, st *store.Store, job store.Job, xmlPath string, nopt nmap.Opts, timeout time.Duration) {
	f, err := os.Open(xmlPath)
	if err != nil {
		return
	}
	plans := map[string]nmap.RescuePlan{}
	services := map[string]map[int]model.Service{} // first scan's identification, for refinements from rescued scripts
	var order []string
	_, err = nmap.Parse(f, func(h model.Host) error {
		if p := nmap.PlanRescue(h); !p.Empty() {
			plans[h.Address] = p
			order = append(order, h.Address)
			services[h.Address] = map[int]model.Service{}
			for _, port := range h.Ports {
				if port.Proto == "tcp" {
					services[h.Address][port.Number] = port.Service
				}
			}
		}
		return nil
	})
	f.Close()
	if err != nil || len(plans) == 0 {
		return
	}
	limit := min(timeout, 3*time.Minute)
	for _, addr := range order {
		plan := plans[addr]
		out := filepath.Join(job.RawDir, "rescue-"+strings.NewReplacer(":", "_", "/", "_").Replace(addr)+".xml")
		_ = os.Remove(out)
		args, err := nmap.RescueArgs(addr, plan, out, nopt)
		if err != nil {
			continue
		}
		tool, argv := nmap.Command(nopt, args)
		_, _ = runner.Run(ctx, runner.Spec{Tool: tool, Args: argv, Timeout: limit, StdoutFile: out + ".stdout", MaxStdout: 64 << 20})
		rf, err := os.Open(out)
		if err != nil {
			continue
		}
		assetID, aerr := st.AssetID(ctx, addr)
		var got []string
		_, _ = nmap.Parse(rf, func(h model.Host) error {
			if aerr != nil {
				return nil
			}
			for _, p := range h.Ports {
				wanted := map[string]bool{}
				for _, sname := range plan[p.Number] {
					wanted[sname] = true
				}
				for _, sc := range p.Scripts {
					if !wanted[sc.ID] || strings.TrimSpace(sc.Output) == "" {
						continue
					}
					o := sc.Output
					if len(o) > 8192 {
						o = o[:8192]
					}
					if st.SetKB(ctx, job.ScanID, assetID, store.ScriptKey(p.Number, p.Proto, sc.ID), o, "nmap") == nil {
						got = append(got, fmt.Sprintf("%s on %d", sc.ID, p.Number))
					}
					if svc, ok := services[addr][p.Number]; ok && sc.ID == "smb-os-discovery" && nmap.RefineSamba(&svc, sc.Output) {
						_ = st.SetServiceVersion(ctx, job.ScanID, assetID, p.Number, p.Proto, svc.Product, svc.Version, svc.CPEs)
					}
				}
			}
			return nil
		})
		rf.Close()
		if aerr == nil {
			reason := "the first scan returned no output for these scripts: " + strings.Join(plan.Scripts(), ", ")
			if len(got) > 0 {
				reason += "; the retry recovered " + strings.Join(got, ", ")
			} else {
				reason += "; the retry returned nothing either"
			}
			_ = st.RecordCheckRun(ctx, job.ScanID, assetID, "nse-rescue", "ran", reason)
		}
	}
}

// identifyUnnamed runs Nmap's default version detection, once per host, on the open ports the port scan could not name (see
// nmap.PlanIdentify), and stores the names it learns. Like the rescue pass it never fails the job.
func identifyUnnamed(ctx context.Context, st *store.Store, job store.Job, xmlPath string, nopt nmap.Opts, timeout time.Duration) {
	f, err := os.Open(xmlPath)
	if err != nil {
		return
	}
	plans := map[string][]int{}
	var order []string
	_, err = nmap.Parse(f, func(h model.Host) error {
		if p := nmap.PlanIdentify(h); len(p) > 0 {
			plans[h.Address] = p
			order = append(order, h.Address)
		}
		return nil
	})
	f.Close()
	if err != nil || len(plans) == 0 {
		return
	}
	limit := min(timeout, 5*time.Minute)
	for _, addr := range order {
		out := filepath.Join(job.RawDir, "identify-"+strings.NewReplacer(":", "_", "/", "_").Replace(addr)+".xml")
		_ = os.Remove(out)
		args, err := nmap.IdentifyArgs(addr, plans[addr], out, nopt)
		if err != nil {
			continue
		}
		tool, argv := nmap.Command(nopt, args)
		_, runErr := runner.Run(ctx, runner.Spec{Tool: tool, Args: argv, Timeout: limit, StdoutFile: out + ".stdout", MaxStdout: 16 << 20})
		rf, err := os.Open(out)
		if err != nil {
			continue
		}
		assetID, aerr := st.AssetID(ctx, addr)
		var named []string
		_, _ = nmap.Parse(rf, func(h model.Host) error {
			if aerr != nil {
				return nil
			}
			for _, p := range h.Ports {
				if p.Proto != "tcp" || p.Service.Name == "" || p.Service.Name == "unknown" {
					continue
				}
				if ok, err := st.SetServiceIdentity(ctx, job.ScanID, assetID, p.Number, p.Proto, p.Service); err == nil && ok {
					named = append(named, fmt.Sprintf("%d %s", p.Number, p.Service.Name))
				}
			}
			return nil
		})
		rf.Close()
		if aerr == nil {
			reason := fmt.Sprintf("full version detection on %d unnamed port(s)", len(plans[addr]))
			if len(named) > 0 {
				reason += "; named " + strings.Join(named, ", ")
			}
			state := "ran"
			if runErr != nil { // killed at the limit: the XML has no host, so "none could be named" would be a guess
				state = "error"
				reason += fmt.Sprintf("; Nmap did not finish within %s (%v)", limit, runErr)
			} else if len(named) == 0 {
				reason += "; none could be named"
			}
			_ = st.RecordCheckRun(ctx, job.ScanID, assetID, "service-identify", state, reason)
		}
	}
}
