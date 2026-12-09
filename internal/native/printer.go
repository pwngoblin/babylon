package native

import (
	"fmt"
	"regexp"
	"strings"

	"babylon/internal/store"
)

// Network printers. Babylon never sends data to a raw print port: anything written to 9100 may be printed, which is
// why Nmap's own version detection skips 9100-9107. This check only reads what the port scan already found.
//
// Port 9100 alone is not a printer: Nmap names any open 9100 "jetdirect" from its port table, and Prometheus
// node_exporter listens there too. So the finding needs a second sign that the host is a printer: an LPD (515) or IPP
// (631) port that is not a CUPS server, or a service whose product names a printer.

var printerProduct = regexp.MustCompile(`(?i)\b(printer|jetdirect|laserjet|officejet|pagewide|deskjet|lexmark|xerox|kyocera|ricoh|konica|bizhub|brother|epson|canon|imagerunner|sharp mx|oki(data)?|zebra|lanier|savin|toshiba e-studio|fuji ?xerox|pjl)\b`)

// printerSign returns why the host looks like a printer, or "".
func printerSign(e *Env) string {
	for _, s := range e.Services {
		if s.Proto != "tcp" {
			continue
		}
		text := s.Product + " " + s.Extra + " " + s.Banner
		if s.Port != 9100 && printerProduct.MatchString(text) {
			return fmt.Sprintf("%d/tcp identifies as %q", s.Port, strings.TrimSpace(snippet(s.Product+" "+s.Version, 80)))
		}
		cups := strings.Contains(strings.ToLower(text), "cups")
		switch {
		case s.Port == 515:
			return "515/tcp (LPD) is open"
		case s.Port == 631 && !cups:
			return "631/tcp (IPP) is open and is not a CUPS server"
		}
	}
	return ""
}

func rawPrintPorts(e *Env) []store.ServiceInfo {
	var out []store.ServiceInfo
	for _, s := range e.Services {
		if s.Proto == "tcp" && s.Port >= 9100 && s.Port <= 9103 && (s.Name == "" || s.Name == "jetdirect" || s.Name == "unknown" || strings.HasPrefix(s.Name, "pdl")) {
			out = append(out, s)
		}
	}
	return out
}

var printerRawPort = Check{
	ID: "printer-raw-port", Name: "Printer accepts raw print jobs (JetDirect/PJL)", Family: "Misconfiguration",
	Needs: func(e *Env) string {
		if len(rawPrintPorts(e)) == 0 {
			return "no raw print port (9100-9103) open"
		}
		if printerSign(e) == "" {
			return "9100 is open but nothing else says the host is a printer (node_exporter also uses 9100)"
		}
		return ""
	},
	Run: func(e *Env) []Finding {
		sign := printerSign(e)
		var out []Finding
		for _, s := range rawPrintPorts(e) {
			out = append(out, Finding{Port: s.Port, Proto: "tcp", Title: "Network Printer Raw Print Port (JetDirect/PJL) Reachable", Severity: "medium",
				Synopsis:    "The printer accepts unauthenticated raw print jobs and PJL commands on this port.",
				Description: "Anything sent to a raw print port is processed without authentication. Besides printing, PJL and PostScript commands sent here can read device settings and, on many models, read or write files on the printer's storage, change its configuration or start a firmware update.",
				Remediation: "Limit the raw print port to print servers with the printer's access list or a firewall, disable PJL file-system access and firmware updates over the print channel, and prefer IPP over TLS with authentication.",
				Evidence:    fmt.Sprintf("%d/tcp open; printer evidence: %s. No data was sent to the print port.", s.Port, sign),
				Detection:   "config", Confidence: "firm"})
		}
		return out
	},
}
