package native

import (
	"fmt"
	"regexp"
	"strings"

	"babylon/internal/policy"
)

// Available returns the built-in checks permitted at a safety level. Checks above
// it are not offered at all (and Order would reject them), so a scan without
// --allow-active never even loads the probing checks.
func Available(max policy.Safety) []Check {
	var out []Check
	for _, c := range Builtin() {
		if c.Safety <= max {
			out = append(out, c)
		}
	}
	return out
}

// Builtin returns Babylon's built-in checks.
func Builtin() []Check {
	base := []Check{
		// one check per line: a shared long line is where merge resolutions dropped entries (2026-12-12)
		sshWeakAlgorithms,
		redisUnauth,
		ftpAnonymous,
		smbSigning,
		smbv1,
		memcachedOpen,
		mongodbOpen,
		x11Open,
		nfsExports,
		dnsRecursion,
		snmpPublic,
		vncNoAuth,
		telnetService,
		httpTrace,
		tlsWeakness,
		sshKeys,
		printerRawPort,
		deviceType,
		tlsHostname,
		nseVulnCheck,
		httpCookieFlags,
		httpInternalIP,
	}
	base = append(base, windowsChecks()...)
	base = append(base, smbChecks()...)
	return append(base, probeChecks()...)
}

func scriptNeeds(id string) func(*Env) string {
	return func(e *Env) string {
		if len(e.ScriptAnywhere(id)) == 0 {
			return "no " + id + " result (service absent or script found nothing)"
		}
		return ""
	}
}

// perHit runs fn for each service that produced output for a script.
func perHit(e *Env, script string, fn func(ScriptHit) *Finding) []Finding {
	var out []Finding
	for _, h := range e.ScriptAnywhere(script) {
		if f := fn(h); f != nil {
			f.Port, f.Proto = h.Service.Port, h.Service.Proto
			out = append(out, *f)
		}
	}
	return out
}

// ---- SSH ----

var sshWeakKex = map[string]string{
	"diffie-hellman-group1-sha1": "1024-bit Diffie-Hellman with SHA-1", "diffie-hellman-group14-sha1": "SHA-1 key exchange",
	"diffie-hellman-group-exchange-sha1": "SHA-1 key exchange", "rsa1024-sha1": "1024-bit RSA with SHA-1",
}
var sshWeakCiphers = []string{"3des-cbc", "arcfour", "arcfour128", "arcfour256", "blowfish-cbc", "cast128-cbc", "des-cbc", "rijndael-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc"}
var sshWeakMACs = []string{"hmac-md5", "hmac-md5-96", "hmac-sha1-96", "umac-64@openssh.com", "hmac-ripemd160"}
var sshWeakHostKeys = []string{"ssh-dss"}

// sshIssue is one SSH weakness as Nessus reports them: each on its own, with its own fix.
type sshIssue struct{ key, title, sev, syn, desc, fix string }

var sshIssues = []sshIssue{
	{"weak-cipher", "SSH Weak Encryption Algorithms Enabled", "medium",
		"The SSH server offers broken or no encryption (arcfour/RC4, single DES or none).",
		"RC4 has a biased keystream, single DES keys can be searched exhaustively, and 'none' sends the session in clear text.",
		"Remove arcfour*, des-cbc and none from Ciphers in sshd_config; use chacha20-poly1305, aes-gcm or aes-ctr."},
	{"cbc", "SSH Server CBC Mode Ciphers Enabled", "low",
		"The SSH server offers ciphers in CBC mode.",
		"SSH's use of CBC lets an attacker who can tamper with the connection recover small amounts of plaintext (CVE-2008-5161), and CBC with encrypt-then-MAC is open to Terrapin.",
		"Remove the *-cbc ciphers from Ciphers in sshd_config; use chacha20-poly1305, aes-gcm or aes-ctr."},
	{"weak-mac", "SSH Weak MAC Algorithms Enabled", "low",
		"The SSH server offers MD5-based or truncated (96-bit or 64-bit) message authentication.",
		"Weak or short MACs make it easier to forge or tamper with packets of the session.",
		"Remove hmac-md5*, *-96, umac-64 and hmac-ripemd160 from MACs in sshd_config; prefer the *-etm@openssh.com SHA-2 MACs."},
	{"weak-kex", "SSH Weak Key Exchange Algorithms Enabled", "low",
		"The SSH server offers key exchange with SHA-1 or a 1024-bit group.",
		"A 1024-bit Diffie-Hellman group can be precomputed by a well-resourced attacker, and SHA-1 is no longer collision resistant. RFC 9142 deprecates these methods.",
		"Remove diffie-hellman-group1-sha1, diffie-hellman-group14-sha1 and diffie-hellman-group-exchange-sha1 from KexAlgorithms; use curve25519-sha256 or sntrup761x25519/mlkem768x25519."},
	{"dsa-hostkey", "SSH DSA Host Key Offered", "low",
		"The SSH server offers a DSA (ssh-dss) host key.",
		"DSA host keys are limited to 1024 bits with SHA-1 and were removed from OpenSSH; clients may fail to verify the server or rely on a weak key.",
		"Remove the DSA HostKey and offer Ed25519, ECDSA or RSA (rsa-sha2) host keys."},
	{"terrapin", "SSH Terrapin Prefix Truncation Weakness (CVE-2023-48795)", "medium",
		"The SSH server is open to the Terrapin prefix truncation attack.",
		"With ChaCha20-Poly1305, or a CBC cipher with an encrypt-then-MAC algorithm, an attacker on the network path can drop messages at the start of the secure channel without detection, for example to downgrade keystroke-timing protections. The server does not advertise strict key exchange (kex-strict-s-v00@openssh.com), the countermeasure.",
		"Upgrade to an SSH server with strict key exchange (OpenSSH 9.6 or later, or a vendor fix for CVE-2023-48795), or disable chacha20-poly1305@openssh.com and the CBC ciphers paired with *-etm MACs."},
}

var sshWeakAlgorithms = Check{
	ID: "ssh-weak-algorithms", Name: "SSH server supports weak algorithms", Family: "Misconfiguration",
	Needs: scriptNeeds("ssh2-enum-algos"),
	Run: func(e *Env) []Finding {
		var out []Finding
		for _, h := range e.ScriptAnywhere("ssh2-enum-algos") {
			for _, f := range sshIssueFindings(parseSSHAlgos(h.Output)) {
				f.Port, f.Proto = h.Service.Port, h.Service.Proto
				out = append(out, f)
			}
		}
		return out
	},
}

// parseSSHAlgos reads ssh2-enum-algos output into algorithm lists by section (kex, hostkey, cipher, mac). Nmap may
// print the counts first and the lists later under repeated headers; both forms are read.
func parseSSHAlgos(out string) map[string][]string {
	algos := map[string][]string{}
	seen := map[string]bool{}
	section := ""
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(t, "kex_algorithms"):
			section = "kex"
		case strings.HasPrefix(t, "server_host_key_algorithms"):
			section = "hostkey"
		case strings.HasPrefix(t, "encryption_algorithms"):
			section = "cipher"
		case strings.HasPrefix(t, "mac_algorithms"):
			section = "mac"
		case strings.HasPrefix(t, "compression_algorithms"):
			section = ""
		case t != "" && section != "" && !seen[section+" "+t]:
			seen[section+" "+t] = true
			algos[section] = append(algos[section], t)
		}
	}
	return algos
}

func sshIssueFindings(a map[string][]string) []Finding {
	hits := map[string][]string{}
	for _, k := range a["kex"] {
		if why, ok := sshWeakKex[k]; ok {
			hits["weak-kex"] = append(hits["weak-kex"], fmt.Sprintf("kex: %s (%s)", k, why))
		}
	}
	cbc, etm := false, false
	for _, c := range a["cipher"] {
		switch {
		case strings.HasPrefix(c, "arcfour") || c == "des-cbc" || c == "des-cbc@ssh.com" || c == "none":
			hits["weak-cipher"] = append(hits["weak-cipher"], "cipher: "+c)
		}
		if strings.Contains(c, "-cbc") {
			cbc = true
			hits["cbc"] = append(hits["cbc"], "cipher: "+c)
		}
	}
	for _, m := range a["mac"] {
		if contains(sshWeakMACs, m) {
			hits["weak-mac"] = append(hits["weak-mac"], "mac: "+m)
		}
		if strings.Contains(m, "-etm@openssh.com") {
			etm = true
		}
	}
	for _, k := range a["hostkey"] {
		if contains(sshWeakHostKeys, k) {
			hits["dsa-hostkey"] = append(hits["dsa-hostkey"], "host key: "+k)
		}
	}
	chacha := contains(a["cipher"], "chacha20-poly1305@openssh.com")
	if len(a["kex"]) > 0 && (chacha || (cbc && etm)) && !contains(a["kex"], "kex-strict-s-v00@openssh.com") {
		why := "chacha20-poly1305@openssh.com offered"
		if !chacha {
			why = "CBC ciphers offered together with encrypt-then-MAC algorithms"
		}
		hits["terrapin"] = []string{why, "kex-strict-s-v00@openssh.com not advertised"}
	}
	var out []Finding
	for _, is := range sshIssues {
		if len(hits[is.key]) == 0 {
			continue
		}
		f := Finding{Key: is.key, Title: is.title, Severity: is.sev, Synopsis: is.syn, Description: is.desc,
			Remediation: is.fix, Evidence: strings.Join(hits[is.key], "\n"), Detection: "config"}
		if is.key == "terrapin" {
			f.CVEs = []string{"CVE-2023-48795"}
		}
		out = append(out, f)
	}
	return out
}

// WeakSSHAlgorithms lists every weak algorithm ssh2-enum-algos output shows, one per line.
func WeakSSHAlgorithms(out string) []string {
	var weak []string
	for _, f := range sshIssueFindings(parseSSHAlgos(out)) {
		if f.Key == "terrapin" {
			continue
		}
		for _, l := range strings.Split(f.Evidence, "\n") {
			if !contains(weak, l) {
				weak = append(weak, l)
			}
		}
	}
	return weak
}

// ---- unauthenticated data services ----

var redisUnauth = Check{
	ID: "redis-unauth", Name: "Redis accessible without authentication", Family: "Misconfiguration",
	Needs: scriptNeeds("redis-info"),
	Run: func(e *Env) []Finding {
		return perHit(e, "redis-info", func(h ScriptHit) *Finding {
			if !strings.Contains(h.Output, "Version:") { // INFO only answers when unauthenticated
				return nil
			}
			return &Finding{
				Title: "Redis Server - Unauthenticated Access", Severity: "high",
				Synopsis:    "A Redis server answers commands without authentication.",
				Description: "Anyone who can reach this port can read and modify all data and, with common configurations, achieve code execution on the host.",
				Remediation: "Enable authentication (requirepass / ACLs), bind Redis to localhost or a private interface, and restrict access with a firewall.",
				Evidence:    firstLines(h.Output, 8),
			}
		})
	},
}

var memcachedOpen = Check{
	ID: "memcached-open", Name: "Memcached accessible without authentication", Family: "Misconfiguration",
	Needs: scriptNeeds("memcached-info"),
	Run: func(e *Env) []Finding {
		return perHit(e, "memcached-info", func(h ScriptHit) *Finding {
			low := strings.ToLower(h.Output)
			// memcached-info prints "Process ID", "Uptime" and server stats only when the
			// server answered `stats` without authentication.
			if !strings.Contains(low, "process id") && !strings.Contains(low, "uptime") && !strings.Contains(low, "version") {
				return nil
			}
			return &Finding{
				Title: "Memcached Server Accessible Without Authentication", Severity: "high",
				Synopsis:    "A memcached server answers to unauthenticated requests.",
				Description: "Exposed memcached leaks cached data and can be abused for amplification attacks.",
				Remediation: "Bind memcached to localhost or a private interface, enable SASL authentication, and filter the port at the firewall.",
				Evidence:    firstLines(h.Output, 8),
			}
		})
	},
}

var mongodbOpen = Check{
	ID: "mongodb-open", Name: "MongoDB accessible without authentication", Family: "Misconfiguration",
	Needs: scriptNeeds("mongodb-info"),
	Run: func(e *Env) []Finding {
		return perHit(e, "mongodb-info", func(h ScriptHit) *Finding {
			if !strings.Contains(h.Output, "MongoDB Build info") {
				return nil
			}
			return &Finding{
				Title: "MongoDB Server Accessible Without Authentication", Severity: "high",
				Synopsis:    "A MongoDB server returns server information without authentication.",
				Description: "Unauthenticated MongoDB access commonly exposes the full database to the network.",
				Remediation: "Enable authentication (security.authorization), bind to a private interface, and restrict access with a firewall.",
				Evidence:    firstLines(h.Output, 8),
			}
		})
	},
}

var x11Open = Check{
	ID: "x11-open", Name: "X11 server accepts connections", Family: "Misconfiguration",
	Needs: func(e *Env) string {
		if len(x11Findings(e)) > 0 || len(e.ScriptAnywhere("x11-access")) > 0 {
			return ""
		}
		return "no X11 service that accepts connections (no x11-access result and Nmap's X11 probe did not report open)"
	},
	Run: x11Findings,
}

func x11Findings(e *Env) []Finding {
	mk := func(port int, proto, ev string) Finding {
		return Finding{Port: port, Proto: proto,
			Title: "X11 Server Accepts Unauthenticated Connections", Severity: "critical",
			Synopsis:    "An X server grants access to remote clients without authentication.",
			Description: "Remote clients can capture the screen, log keystrokes and inject input.",
			Remediation: "Disable TCP listening in the X server (-nolisten tcp) or require MIT-MAGIC-COOKIE authentication.",
			Evidence:    ev}
	}
	var out []Finding
	done := map[int]bool{}
	for _, h := range e.ScriptAnywhere("x11-access") {
		if strings.Contains(h.Output, "X server access is granted") {
			done[h.Service.Port] = true
			out = append(out, mk(h.Service.Port, h.Service.Proto, firstLines(h.Output, 4)))
		}
	}
	// Nmap's X11 version probe sends a connection setup without credentials and reports "(open)" when the server
	// accepts it; the x11-access script is silent against some servers (Xvfb -ac in the lab) that the probe sees.
	for _, s := range e.Services {
		if s.Proto == "tcp" && strings.EqualFold(s.Name, "X11") && strings.EqualFold(strings.TrimSpace(s.Extra), "open") && !done[s.Port] {
			out = append(out, mk(s.Port, s.Proto, fmt.Sprintf("Nmap X11 probe: %s (open): the connection setup without credentials was accepted", s.Product)))
		}
	}
	return out
}

var vncNoAuth = Check{
	ID: "vnc-no-auth", Name: "VNC server without authentication", Family: "Misconfiguration",
	Needs: scriptNeeds("vnc-info"),
	Run: func(e *Env) []Finding {
		return perHit(e, "vnc-info", func(h ScriptHit) *Finding {
			if !regexp.MustCompile(`(?i)\bNone\b`).MatchString(h.Output) {
				return nil
			}
			return &Finding{
				Title: "VNC Server Allows Connections Without Authentication", Severity: "critical",
				Synopsis:    "The VNC server offers the 'None' security type.",
				Description: "Anyone who can reach the port gets full interactive control of the desktop.",
				Remediation: "Require VNC authentication or tunnel VNC through SSH/VPN and block direct access.",
				Evidence:    firstLines(h.Output, 8),
			}
		})
	},
}

// ---- file/name services ----

var ftpAnonymous = Check{
	ID: "ftp-anon", Name: "Anonymous FTP login allowed", Family: "Misconfiguration",
	Needs: scriptNeeds("ftp-anon"),
	Run: func(e *Env) []Finding {
		return perHit(e, "ftp-anon", func(h ScriptHit) *Finding {
			if !strings.Contains(h.Output, "Anonymous FTP login allowed") {
				return nil
			}
			return &Finding{
				Title: "Anonymous FTP Login Allowed", Severity: "medium",
				Synopsis:    "The FTP server accepts anonymous logins.",
				Description: "Anonymous users can list, and often download or upload, files.",
				Remediation: "Disable anonymous access unless it is required, and make any anonymous area read-only.",
				Evidence:    firstLines(h.Output, 10),
			}
		})
	},
}

var nfsExports = Check{
	ID: "nfs-exports", Name: "NFS exports visible", Family: "Misconfiguration",
	Needs: scriptNeeds("nfs-showmount"),
	Run: func(e *Env) []Finding {
		return perHit(e, "nfs-showmount", func(h ScriptHit) *Finding {
			return &Finding{
				Title: "NFS Exports Are Listed to Remote Hosts", Severity: "medium",
				Synopsis:    "The NFS server reveals its export list.",
				Description: "Exports may be mountable by untrusted hosts, exposing file systems.",
				Remediation: "Restrict exports to specific client hosts or networks and review export options (e.g. no_root_squash).",
				Evidence:    firstLines(h.Output, 12),
			}
		})
	},
}

var dnsRecursion = Check{
	ID: "dns-recursion", Name: "DNS server allows recursion", Family: "Misconfiguration",
	Needs: scriptNeeds("dns-recursion"),
	Run: func(e *Env) []Finding {
		return perHit(e, "dns-recursion", func(h ScriptHit) *Finding {
			if !strings.Contains(h.Output, "Recursion appears to be enabled") {
				return nil
			}
			return &Finding{
				Title: "DNS Server Allows Recursive Queries From Arbitrary Clients", Severity: "medium",
				Synopsis:    "An open resolver can be abused for amplification attacks and cache snooping.",
				Description: "The DNS server resolves names for any client that asks.",
				Remediation: "Restrict recursion to trusted networks (allow-recursion / access control).",
				Evidence:    firstLines(h.Output, 4),
			}
		})
	},
}

var snmpPublic = Check{
	ID: "snmp-public", Name: "SNMP answers to the public community", Family: "Misconfiguration",
	Needs: scriptNeeds("snmp-info"),
	Run: func(e *Env) []Finding {
		return perHit(e, "snmp-info", func(h ScriptHit) *Finding {
			return &Finding{
				Title: "SNMP Agent Responds to the Default 'public' Community String", Severity: "medium",
				Synopsis:    "System information is readable with a default community string.",
				Description: "SNMP v1/v2c community strings are passwords sent in clear text; the default exposes device details and, if writable, configuration.",
				Remediation: "Change the community strings, prefer SNMPv3, and restrict access to management hosts.",
				Evidence:    firstLines(h.Output, 8),
			}
		})
	},
}

var telnetService = Check{
	ID: "telnet-service", Name: "Telnet service present", Family: "Misconfiguration",
	Needs: func(e *Env) string {
		if !e.HasService("telnet") {
			return "no telnet service"
		}
		return ""
	},
	Run: func(e *Env) []Finding {
		var out []Finding
		for _, s := range e.Services {
			if strings.EqualFold(s.Name, "telnet") {
				out = append(out, Finding{Port: s.Port, Proto: s.Proto, Title: "Cleartext Telnet Service Is Running", Severity: "medium",
					Synopsis:    "Telnet transmits credentials and data without encryption.",
					Description: "Anyone able to observe the traffic can read passwords and session contents.",
					Remediation: "Disable Telnet and use SSH.", Evidence: fmt.Sprintf("telnet open on %d/%s", s.Port, s.Proto)})
			}
		}
		return out
	},
}

// ---- SMB ----

var smbSigning = Check{
	ID: "smb-signing", Name: "SMB signing not required", Family: "Misconfiguration",
	Needs: func(e *Env) string {
		if len(e.ScriptAnywhere("smb2-security-mode"))+len(e.ScriptAnywhere("smb-security-mode")) == 0 {
			return "no SMB security-mode result"
		}
		return ""
	},
	Run: func(e *Env) []Finding {
		var out []Finding
		for _, id := range []string{"smb2-security-mode", "smb-security-mode"} {
			out = append(out, perHit(e, id, func(h ScriptHit) *Finding {
				low := strings.ToLower(h.Output)
				if !strings.Contains(low, "not required") && !strings.Contains(low, "not enabled") && !strings.Contains(low, "disabled") {
					return nil
				}
				return &Finding{
					Title: "SMB Signing Not Required", Severity: "medium",
					Synopsis:    "The SMB server does not require message signing.",
					Description: "Without required signing an attacker positioned on the network can relay or tamper with SMB traffic (NTLM relay attacks).",
					Remediation: "Require SMB signing (Windows: 'Microsoft network server: Digitally sign communications (always)'; Samba: server signing = mandatory).",
					Evidence:    firstLines(h.Output, 6),
				}
			})...)
		}
		return out
	},
}

var smbv1 = Check{
	ID: "smbv1", Name: "SMBv1 enabled", Family: "Misconfiguration",
	Needs: scriptNeeds("smb-protocols"),
	Run: func(e *Env) []Finding {
		return perHit(e, "smb-protocols", func(h ScriptHit) *Finding {
			if !strings.Contains(h.Output, "NT LM 0.12") && !strings.Contains(strings.ToUpper(h.Output), "SMBV1") {
				return nil
			}
			return &Finding{
				Title: "SMBv1 Protocol Is Enabled", Severity: "high",
				Synopsis:    "The server supports the obsolete SMBv1 dialect.",
				Description: "SMBv1 has known critical weaknesses and was the vector for wormable attacks such as EternalBlue-class exploits.",
				Remediation: "Disable SMBv1 and require SMB 2.1 or later.",
				Evidence:    firstLines(h.Output, 8),
			}
		})
	},
}

// ---- HTTP ----

var httpTrace = Check{
	ID: "http-trace", Name: "HTTP TRACE enabled", Family: "Misconfiguration",
	Needs: scriptNeeds("http-methods"),
	Run: func(e *Env) []Finding {
		return perHit(e, "http-methods", func(h ScriptHit) *Finding {
			if !strings.Contains(h.Output, "TRACE") {
				return nil
			}
			return &Finding{
				Title: "HTTP TRACE Method Is Enabled", Severity: "low",
				Synopsis:    "The web server allows the HTTP TRACE method.",
				Description: "TRACE can aid cross-site tracing attacks that expose request headers such as cookies.",
				Remediation: "Disable TRACE (Apache: TraceEnable off; nginx does not enable it by default).",
				Evidence:    firstLines(h.Output, 4),
			}
		})
	},
}

// ---- TLS ----

var tlsWeakness = Check{
	ID: "tls-weakness", Name: "TLS configuration weaknesses", Family: "Misconfiguration",
	Needs: func(e *Env) string {
		if len(e.TLS) == 0 {
			return "no TLS services"
		}
		return ""
	},
	Run: func(e *Env) []Finding {
		var out []Finding
		for _, t := range e.TLS {
			v := viewFromNmap(t.Protocols, t.Subject, t.Issuer, t.NotBefore, t.NotAfter, t.SigAlgo, t.KeyType, t.KeyBits)
			out = append(out, tlsIssueFindings(t.Port, t.Proto, v, e.Now)...)
		}
		return out
	},
}

// ---- helpers ----

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func firstLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = append(lines[:n], "…")
	}
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], " \t")
	}
	return strings.Join(lines, "\n")
}

// Max returns the highest safety level of the given checks.
func Max(checks []Check) policy.Safety {
	m := policy.SafetyReadOnly
	for _, c := range checks {
		if c.Safety > m {
			m = c.Safety
		}
	}
	return m
}
