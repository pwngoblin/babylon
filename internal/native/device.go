package native

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"babylon/internal/policy"
)

// Device identification (issue #73), modelled on Nessus's "Device Type" plugin: name what kind of device a host is
// from evidence the scan already holds (service products and banners, HTTP titles and server headers, SNMP sysDescr,
// TLS certificate subjects, the OS fingerprint). Nothing is sent to the host.
//
// The class is reported as an informational finding and drives one safety rule: printers and OT/ICS devices are
// treated as fragile, so probe-level checks skip them, as Nessus does by default ("Scan network printers" and
// "Scan operational technology devices" are off). --scan-fragile-devices turns that off.

// Device classes.
const (
	DevicePrinter    = "printer"
	DeviceICS        = "ics"
	DeviceCamera     = "camera"
	DeviceRouter     = "router"
	DeviceNAS        = "nas"
	DeviceHypervisor = "hypervisor"
	DeviceBMC        = "bmc"
)

var deviceLabels = map[string]string{
	DevicePrinter: "printer", DeviceICS: "industrial control system (OT/ICS)", DeviceCamera: "camera or video recorder",
	DeviceRouter: "router or firewall", DeviceNAS: "storage appliance (NAS)", DeviceHypervisor: "hypervisor",
	DeviceBMC: "server management controller (BMC)",
}

// FragileClass reports whether a device class must not receive active probes by default.
func FragileClass(class string) bool { return class == DevicePrinter || class == DeviceICS }

// deviceRules are word-bounded product names. Each names one vendor product or a generic device word; a match in any
// evidence text votes for the class. Order matters only for ties (see ClassifyDevice).
var deviceRules = []struct {
	class string
	re    *regexp.Regexp
}{
	{DevicePrinter, regexp.MustCompile(`(?i)\b(laserjet|officejet|pagewide|deskjet|designjet|jetdirect|hp-chaiserver|printer|lexmark|xerox|kyocera|ricoh|bizhub|konica minolta|brother (hl|mfc|dcp)|epson|imagerunner|canon (ir|mf|lbp)|sharp mx|zebra technologies|zebranet|lanier|savin|e-studio)\b`)},
	{DeviceICS, regexp.MustCompile(`(?i)\b(simatic|siemens s7|s7-[0-9]{3,4}|modicon|schneider electric|rockwell|allen-bradley|logix|bacnet|plc|scada|hmi|wago|beckhoff|omron|moxa nport|codesys)\b`)},
	{DeviceCamera, regexp.MustCompile(`(?i)\b(hikvision|dahua|axis (network camera|communications)|ip ?camera|network camera|webcam|dvr|nvr|reolink|vivotek|foscam|amcrest|uniview|mobotix|hanwha|wisenet)\b`)},
	{DeviceRouter, regexp.MustCompile(`(?i)\b(routeros|mikrotik|cisco ios|ios-xe|ios xe|nx-os|cisco asa|adaptive security appliance|junos|juniper|fortigate|fortios|pfsense|opnsense|edgeos|edgerouter|unifi security gateway|dream machine|dd-wrt|openwrt|zyxel|sonicwall|watchguard|pan-os|palo alto|vyos|draytek|router)\b`)},
	{DeviceNAS, regexp.MustCompile(`(?i)\b(synology|diskstation|qnap|qts|truenas|freenas|readynas|wd my ?cloud|terastation|asustor|nas)\b`)},
	{DeviceHypervisor, regexp.MustCompile(`(?i)\b(esxi|vmware vsphere|vmware authentication daemon|proxmox|pve-api|xenserver|xcp-ng|hyper-v|nutanix|ovirt)\b`)},
	{DeviceBMC, regexp.MustCompile(`(?i)\b(idrac[0-9]*|integrated lights-out|ilo [0-9]|hp ilo|supermicro (ipmi|bmc)|megarac|ami bmc|xclarity|integrated management module|baseboard management|openbmc|asrockrack)\b`)},
}

// icsPorts are ports used only by industrial protocols. Others are shared with IT software (20000 DNP3 and Usermin,
// 9600 OMRON FINS and Logstash, 102 ISO-TSAP), so they count only through a product name in deviceRules.
var icsPorts = map[string]string{"502/tcp": "Modbus", "44818/tcp": "EtherNet/IP", "47808/udp": "BACnet"}

// deviceEvidence lists (source, text) pairs for a host.
func deviceEvidence(e *Env) [][2]string {
	var out [][2]string
	add := func(src, text string) {
		if t := strings.TrimSpace(text); t != "" {
			out = append(out, [2]string{src, t})
		}
	}
	osSeen := map[string]bool{}
	for _, s := range e.Services {
		where := fmt.Sprintf("%d/%s", s.Port, s.Proto)
		add(where+" service", strings.Join([]string{s.Product, s.Version, s.Extra}, " "))
		add(where+" banner", s.Banner)
		for _, id := range []string{"http-title", "http-server-header", "snmp-sysdescr", "ssl-cert"} {
			if out, ok := e.Script(s.Port, s.Proto, id); ok {
				if id == "ssl-cert" {
					out = firstLine(out) // the subject line; the rest is dates and hashes
				}
				add(where+" "+id, out)
			}
		}
		if s.OS != "" && !osSeen[s.OS] {
			osSeen[s.OS] = true
			add("OS fingerprint", s.OS)
		}
	}
	for _, t := range e.TLS {
		add(fmt.Sprintf("%d/%s TLS subject", t.Port, t.Proto), t.Subject)
	}
	return out
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// ClassifyDevice returns the device class with the evidence for it, or "" when nothing names one. Each evidence text
// votes once per class; the class with most votes wins, ties go to the class listed first in deviceRules (fragile
// classes first, so a printer that also runs a web server stays a printer). A generic Linux or Windows server is "".
func ClassifyDevice(e *Env) (string, []string) {
	votes := map[string][]string{}
	for _, ev := range deviceEvidence(e) {
		for _, r := range deviceRules {
			if m := r.re.FindString(ev[1]); m != "" {
				votes[r.class] = append(votes[r.class], fmt.Sprintf("%s: %q", ev[0], snippet(ev[1], 100)))
			}
		}
	}
	for _, s := range e.Services {
		if name, ok := icsPorts[fmt.Sprintf("%d/%s", s.Port, s.Proto)]; ok {
			votes[DeviceICS] = append(votes[DeviceICS], fmt.Sprintf("%d/%s open (%s, an industrial protocol)", s.Port, s.Proto, name))
		}
	}
	best := ""
	for _, r := range deviceRules {
		if len(votes[r.class]) > len(votes[best]) {
			best = r.class
		}
	}
	if best == "" {
		return "", nil
	}
	ev := votes[best]
	sort.Strings(ev)
	return best, ev
}

var deviceType = Check{
	ID: "device-type", Name: "Device type", Family: "General", Safety: policy.SafetyReadOnly,
	Needs: func(e *Env) string {
		if c, _ := ClassifyDevice(e); c == "" {
			return "no evidence names a device class (a general-purpose host)"
		}
		return ""
	},
	Run: func(e *Env) []Finding {
		c, ev := ClassifyDevice(e)
		if c == "" {
			return nil
		}
		desc := "Babylon identified the kind of device from evidence the scan already collected; nothing extra was sent to the host."
		if FragileClass(c) {
			desc += " Devices of this kind are fragile: unless --scan-fragile-devices is given, probe-level checks are not sent to them."
		}
		return []Finding{{Title: "Device Type: " + deviceLabels[c], Severity: "info",
			Synopsis:    "It is possible to guess the remote device type.",
			Description: desc,
			Evidence:    strings.Join(ev, "\n"), Confidence: "firm"}}
	},
}

// DeviceFragile reports whether a host should be treated as fragile because of its device class, with the reason.
func DeviceFragile(e *Env) (bool, string) {
	c, _ := ClassifyDevice(e)
	if !FragileClass(c) {
		return false, ""
	}
	return true, "host looks like a " + deviceLabels[c] + " (see Device Type): active probes are not sent to it; use --scan-fragile-devices to scan it anyway"
}
