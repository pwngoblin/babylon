package nmap

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"babylon/internal/model"
)

// The port scan identifies services with --version-light, which only sends the common probes: a service on a port
// other than its usual one is often left unnamed (PostgreSQL on 15432 is "unknown" at light intensity and "PostgreSQL
// DB 13.23" at the default one). Every check that keys on the service name then skips it. Nessus's service detection
// tries more probes on unidentified ports; the identify pass does the same, once, on only those ports.

// maxIdentifyPorts bounds one host's identify pass: a host with hundreds of unnamed ports is usually a filtering
// device answering everything, and the full probe set on each would take a long time for little.
const maxIdentifyPorts = 32

// PlanIdentify lists a host's open TCP ports whose service Nmap could not name. tcpwrapped ports are left out: the
// server closed the connection before any probe could be answered, so more probes learn nothing.
func PlanIdentify(h model.Host) []int {
	var out []int
	for _, p := range h.Ports {
		if p.State != "open" || p.Proto != "tcp" {
			continue
		}
		if n := strings.ToLower(strings.TrimSpace(p.Service.Name)); n == "" || n == "unknown" {
			out = append(out, p.Number)
		}
	}
	sort.Ints(out)
	if len(out) > maxIdentifyPorts {
		out = out[:maxIdentifyPorts]
	}
	return out
}

// IdentifyArgs builds the identify pass for one host: Nmap's default version intensity on the given ports, no scripts.
// Default intensity (7) already names PostgreSQL on 15432; --version-all took minutes for three ports in the lab.
func IdentifyArgs(host string, ports []int, xmlPath string, o Opts) ([]string, error) {
	if err := checkTargets([]string{host}); err != nil {
		return nil, err
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("nothing to identify")
	}
	ps := make([]string, 0, len(ports))
	for _, n := range ports {
		if n < 1 || n > 65535 {
			return nil, fmt.Errorf("invalid port %d", n)
		}
		ps = append(ps, strconv.Itoa(n))
	}
	args := []string{"-Pn", "--open", "-sT", "-p", strings.Join(ps, ","), "-sV"}
	args = append(args, common(xmlPath, o)...)
	return append(args, host), nil
}
