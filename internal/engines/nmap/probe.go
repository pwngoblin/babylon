package nmap

import (
	"encoding/xml"
	"fmt"
	"io"
	"strconv"

	"babylon/internal/policy"
)

// Firewalled-host fast path (issue #126).
//
// The polite profile (-T2) waits 0.4 s between probes to each host and retries a silent port three times. That pacing
// protects fragile hosts that answer, but a host whose firewall drops every probe is not loaded by them: on a real
// Windows 10 PC a 1,000-port polite scan spent about 17 minutes waiting on dropped packets. A short probe of the most
// common ports tells the two apart. A host that returns no RST at all (no closed port) and leaves nearly every probed
// port filtered is behind a dropping firewall; its full scan runs without the inter-probe delay and with one retry.
// The packet-rate cap (--max-rate) still applies, and open ports are scanned exactly as before.

// ProbeTopPorts is how many of Nmap's most common ports the probe tries.
const ProbeTopPorts = 30

// probeFilteredMin is how many of the probed ports must be filtered for a host to count as firewalled.
const probeFilteredMin = ProbeTopPorts * 8 / 10

// ProbeResult counts port states for one host of the probe.
type ProbeResult struct {
	Open, Closed, Filtered int
}

// Firewalled reports whether the host drops probes instead of refusing them: no closed port, and nearly every probed
// port filtered. Open ports are allowed: a PC that serves one port and drops the rest is the typical case.
func (r ProbeResult) Firewalled() bool {
	return r.Closed == 0 && r.Filtered >= probeFilteredMin
}

// ProbeArgs builds the firewall probe: the most common TCP ports, one retry, no service detection. It keeps the
// profile's pacing and rate cap, so it is as gentle as the scan it precedes.
func ProbeArgs(targets []string, xmlPath string, o Opts) ([]string, error) {
	if err := checkTargets(targets); err != nil {
		return nil, err
	}
	args := []string{"-Pn"}
	if o.Privilege.Raw() {
		args = append(args, "-sS")
	} else {
		args = append(args, "-sT")
	}
	args = append(args, "--top-ports", strconv.Itoa(ProbeTopPorts))
	o.Timing.MaxRetries = 1
	args = append(args, common(xmlPath, o)...)
	return append(args, targets...), nil
}

// firewalledInitRTT replaces Nmap's 1 s initial round-trip timeout for a firewalled host. Nothing answers a dropped
// probe, so Nmap never learns a shorter timeout and waits the initial one for every probe: measured on 100 dropped
// ports with -T3 and one retry, 41 s at 1 s, 21 s at 500 ms, 11 s at 250 ms. 500 ms is above LAN and most WAN round
// trips, and Nmap still raises it when real replies (from open ports) are slower.
const firewalledInitRTT = "500ms"

// FirewalledTiming is the pacing for a firewalled host's full scan: nmap's normal timing (no inter-probe delay), one
// retry and a 500 ms initial round-trip timeout. The rate factor (packet cap) and script timeout stay the profile's.
func FirewalledTiming(t policy.Timing) policy.Timing {
	if t.NmapT < 3 {
		t.NmapT = 3
	}
	t.MaxRetries = 1
	if t.InitRTT == "" {
		t.InitRTT = firewalledInitRTT
	}
	return t
}

// ParseProbe reads a probe's XML into per-address counts. Nmap lists a port either on its own or folded into an
// <extraports> count; both are counted.
func ParseProbe(r io.Reader) (map[string]ProbeResult, error) {
	var doc struct {
		Hosts []struct {
			Addresses []struct {
				Addr string `xml:"addr,attr"`
				Type string `xml:"addrtype,attr"`
			} `xml:"address"`
			Extra []struct {
				State string `xml:"state,attr"`
				Count int    `xml:"count,attr"`
			} `xml:"ports>extraports"`
			Ports []struct {
				State struct {
					State string `xml:"state,attr"`
				} `xml:"state"`
			} `xml:"ports>port"`
		} `xml:"host"`
	}
	if err := xml.NewDecoder(io.LimitReader(r, 64<<20)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("probe xml: %w", err)
	}
	out := map[string]ProbeResult{}
	for _, h := range doc.Hosts {
		addr := ""
		for _, a := range h.Addresses {
			if a.Type == "ipv4" || a.Type == "ipv6" {
				addr = a.Addr
				break
			}
		}
		if addr == "" {
			continue
		}
		var res ProbeResult
		add := func(state string, n int) {
			switch state {
			case "open":
				res.Open += n
			case "closed", "unfiltered":
				res.Closed += n // unfiltered also means an RST came back
			case "filtered", "open|filtered", "closed|filtered":
				res.Filtered += n
			}
		}
		for _, e := range h.Extra {
			add(e.State, e.Count)
		}
		for _, p := range h.Ports {
			add(p.State.State, 1)
		}
		out[addr] = res
	}
	return out, nil
}
