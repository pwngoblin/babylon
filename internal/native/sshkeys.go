package native

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// sshKeys reports from two of Nmap's safe default scripts, so it sends nothing of its own: an SSH server that still
// speaks protocol version 1 (sshv1), and RSA or DSA host keys shorter than 2048 bits (ssh-hostkey).
var sshKeys = Check{
	ID: "ssh-keys", Name: "SSH protocol 1 and short host keys", Family: "Misconfiguration",
	Needs: func(e *Env) string {
		if len(e.ScriptAnywhere("ssh-hostkey")) == 0 && len(e.ScriptAnywhere("sshv1")) == 0 {
			return "no ssh-hostkey or sshv1 result (no SSH service)"
		}
		return ""
	},
	Run: func(e *Env) []Finding {
		var out []Finding
		for _, h := range e.ScriptAnywhere("sshv1") {
			if !strings.Contains(strings.ToLower(h.Output), "supports sshv1") {
				continue
			}
			out = append(out, Finding{Port: h.Service.Port, Proto: h.Service.Proto, Key: "sshv1", Severity: "medium",
				Title:    "SSH Protocol Version 1 Supported",
				Synopsis: "The SSH server accepts the obsolete protocol version 1.",
				Description: "SSH-1 has design flaws that let an attacker on the network path recover session keys, insert data " +
					"into a session and hijack it (for example CVE-2001-0361 and CVE-2001-1473). Every current client and server uses SSH-2.",
				Remediation: "Disable protocol 1 (`Protocol 2` in older sshd_config files) or upgrade the SSH server; OpenSSH 7.4 and later no longer contain SSH-1.",
				CVEs:        []string{"CVE-2001-0361", "CVE-2001-1473"},
				Evidence:    "sshv1: " + strings.TrimSpace(h.Output)})
		}
		for _, h := range e.ScriptAnywhere("ssh-hostkey") {
			short := shortHostKeys(h.Output)
			if len(short) == 0 {
				continue
			}
			out = append(out, shortHostKeyFinding(h.Service.Port, h.Service.Proto, strings.Join(short, "\n")))
		}
		return out
	},
}

var hostKeyLine = regexp.MustCompile(`^\s*(\d+)\s+\S+\s+\(([A-Za-z0-9-]+)\)`)

// shortHostKeys returns ssh-hostkey lines ("1024 aa:bb:... (RSA)") for RSA and DSA keys under 2048 bits. Elliptic-curve
// sizes (256, 384, 521) are a different scale and are never short in this sense.
func shortHostKeys(out string) []string {
	var short []string
	for _, line := range strings.Split(out, "\n") {
		m := hostKeyLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		bits, _ := strconv.Atoi(m[1])
		if t := strings.ToUpper(m[2]); (t == "RSA" || t == "DSA") && bits > 0 && bits < 2048 {
			short = append(short, fmt.Sprintf("host key: %d-bit %s (%s)", bits, t, strings.Fields(strings.TrimSpace(line))[1]))
		}
	}
	return short
}

func shortHostKeyFinding(port int, proto, evidence string) Finding {
	return Finding{Port: port, Proto: proto, Key: "short-hostkey", Severity: "low",
		Title:    "SSH Host Key Shorter Than 2048 Bits",
		Synopsis: "The SSH server identifies itself with an RSA or DSA key shorter than 2048 bits.",
		Description: "Keys of 1024 bits are within reach of well-resourced attackers; a forged host key lets them " +
			"impersonate the server to clients that trust it.",
		Remediation: "Generate a new host key (Ed25519, or RSA of at least 3072 bits), remove the short one from HostKey in sshd_config, and tell users the fingerprint changed.",
		Evidence:    evidence}
}
