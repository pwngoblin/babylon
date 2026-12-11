package nmap

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"babylon/internal/model"
	"babylon/internal/policy"
)

// Nmap script results are not fully reliable: a script that needs one quick exchange with a service can come back
// empty when the machine is busy (measured on the lab: redis-info, memcached-info or smb2-security-mode went missing
// in 3 of 9 full scans, never in 4 isolated runs of the same command). An empty result is read as "the service does
// not have this property", so a silently dropped script is a silently dropped finding. The rescue pass re-runs, once,
// only the scripts whose absence would be misread, on only the ports where they are absent.

// rescueByService maps an Nmap service name to the scripts worth one retry. Only scripts whose output is the sole
// evidence for a check are listed; scripts that are often legitimately empty (ftp-syst, http-title) are not.
var rescueByService = map[string][]string{
	"redis":        {"redis-info"},
	"memcached":    {"memcached-info"},
	"mongodb":      {"mongodb-info"},
	"mysql":        {"mysql-info"},
	"ms-sql-s":     {"ms-sql-info"},
	"microsoft-ds": {"smb2-security-mode", "smb-protocols", "smb-os-discovery"},
	"netbios-ssn":  {"smb2-security-mode", "smb-protocols", "smb-os-discovery"},
	"vnc":          {"vnc-info"},
	"ldap":         {"ldap-rootdse"},
	"nfs":          {"nfs-showmount"},
	"rpcbind":      {"rpcinfo"},
	"ssh":          {"ssh2-enum-algos"},
	"ftp":          {"ftp-anon"},
}

// RescuePlan is what to retry on one host: port number -> script names.
type RescuePlan map[int][]string

// PlanRescue lists, for one host, the open TCP ports whose service has a rescue script that produced no output.
func PlanRescue(h model.Host) RescuePlan {
	plan := RescuePlan{}
	for _, p := range h.Ports {
		if p.State != "open" || p.Proto != "tcp" {
			continue
		}
		want := rescueByService[strings.ToLower(p.Service.Name)]
		if len(want) == 0 {
			continue
		}
		have := map[string]bool{}
		for _, s := range p.Scripts {
			if strings.TrimSpace(s.Output) != "" {
				have[s.ID] = true
			}
		}
		for _, w := range want {
			if !have[w] {
				plan[p.Number] = append(plan[p.Number], w)
			}
		}
	}
	return plan
}

// Empty reports whether nothing needs retrying.
func (p RescuePlan) Empty() bool { return len(p) == 0 }

// Ports and Scripts return the sorted union, for building one invocation per host.
func (p RescuePlan) Ports() []int {
	out := make([]int, 0, len(p))
	for n := range p {
		out = append(out, n)
	}
	sort.Ints(out)
	return out
}

func (p RescuePlan) Scripts() []string {
	set := map[string]bool{}
	for _, ss := range p {
		for _, s := range ss {
			set[s] = true
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// RescueArgs builds the retry for one host. Scripts must come from the curated allowlist (a test also pins that
// every rescue script is on it), ports are integers, and the target is a literal address.
func RescueArgs(host string, plan RescuePlan, xmlPath string, o Opts) ([]string, error) {
	if err := checkTargets([]string{host}); err != nil {
		return nil, err
	}
	if plan.Empty() {
		return nil, fmt.Errorf("nothing to rescue")
	}
	for _, s := range plan.Scripts() {
		if policy.NamedNSEReason(s) == "" {
			return nil, fmt.Errorf("NSE script %q is not in the curated allowlist", s)
		}
	}
	ports := make([]string, 0, len(plan))
	for _, n := range plan.Ports() {
		if n < 1 || n > 65535 {
			return nil, fmt.Errorf("invalid port %d", n)
		}
		ports = append(ports, strconv.Itoa(n))
	}
	st := o.Timing.ScriptTimeout
	if st == "" {
		st = "60s"
	}
	// -sV is needed so a service on a non-standard port is recognised and the script's rule fires; only the script
	// output is kept from this run (the earlier -sV result stays authoritative).
	args := []string{"-Pn", "--open", "-sT", "-p", strings.Join(ports, ","), "-sV", "--version-light",
		"--script", strings.Join(plan.Scripts(), ","), "--script-timeout", st}
	args = append(args, common(xmlPath, o)...)
	return append(args, host), nil
}
