package native

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"babylon/internal/model"
)

// One finding per TLS weakness, as Nessus reports them: an SSLv3 server, an RC4 cipher and an expired certificate are
// three problems with three fixes, and a report that folds them into one "TLS weaknesses" item cannot be compared,
// tracked or closed one by one. Both TLS sources feed this: Nmap's ssl-cert and ssl-enum-ciphers (every protocol and
// cipher, key exchange sizes) and, where Nmap collected nothing, Babylon's own handshake probe (versions, certificate).

// tlsView is what is known about one TLS endpoint. Versions use Nmap's names (SSLv3, TLSv1.0 ... TLSv1.3). Ciphers is
// nil when no cipher enumeration ran: then no cipher finding is possible, and none is claimed.
type tlsView struct {
	Versions  []string
	Ciphers   map[string][]model.TLSCipher // by protocol
	Subject   string
	Issuer    string
	NotBefore time.Time
	NotAfter  time.Time
	SigAlgo   string
	KeyType   string
	KeyBits   int
}

func viewFromNmap(protos []model.TLSProtocol, subject, issuer, notBefore, notAfter, sigAlgo, keyType string, keyBits int) tlsView {
	v := tlsView{Subject: subject, Issuer: issuer, SigAlgo: sigAlgo, KeyType: strings.ToLower(keyType), KeyBits: keyBits,
		NotBefore: parseCertTime(notBefore), NotAfter: parseCertTime(notAfter)}
	if len(protos) > 0 {
		v.Ciphers = map[string][]model.TLSCipher{}
		for _, p := range protos {
			v.Versions = append(v.Versions, p.Name)
			v.Ciphers[p.Name] = p.Ciphers
		}
	}
	return v
}

func parseCertTime(s string) time.Time {
	for _, layout := range []string{"2006-01-02T15:04:05", time.RFC3339, "2006-01-02T15:04:05Z07:00", "2006-01-02"} {
		if t, err := time.Parse(layout, strings.TrimSpace(s)); err == nil {
			return t
		}
	}
	return time.Time{}
}

var (
	cipherNull   = regexp.MustCompile(`(?i)_WITH_NULL_|^NULL`)
	cipherAnon   = regexp.MustCompile(`(?i)_anon_`)
	cipherExport = regexp.MustCompile(`(?i)EXPORT`)
	cipherRC4    = regexp.MustCompile(`(?i)RC4`)
	cipher64     = regexp.MustCompile(`(?i)3DES|_DES(40)?_|DES_|IDEA|RC2`) // 64-bit block ciphers
	kexDH        = regexp.MustCompile(`(?i)^dh (\d+)`)
)

type tlsIssue struct {
	key, title, sev, syn, desc, fix string
	cves                            []string
}

var tlsIssueText = map[string]tlsIssue{
	"sslv2": {title: "SSL Version 2 Protocol Enabled", sev: "high", cves: []string{"CVE-2016-0800"},
		syn:  "The service accepts SSL 2.0 connections.",
		desc: "SSL 2.0 has design flaws that allow an attacker to decrypt or tamper with traffic, and a server that offers it lets its RSA key be used to decrypt TLS sessions recorded elsewhere (DROWN).",
		fix:  "Disable SSL 2.0 and SSL 3.0; offer TLS 1.2 and 1.3 only."},
	"sslv3": {title: "SSL Version 3 Protocol Enabled (POODLE)", sev: "high", cves: []string{"CVE-2014-3566"},
		syn:  "The service accepts SSL 3.0 connections.",
		desc: "SSL 3.0's CBC padding is not authenticated, so an attacker who can make a client retry requests can recover plaintext such as cookies (POODLE). The protocol was prohibited by RFC 7568.",
		fix:  "Disable SSL 3.0; offer TLS 1.2 and 1.3 only."},
	"tls10": {title: "TLS Version 1.0 Protocol Enabled", sev: "medium",
		syn:  "The service accepts TLS 1.0 connections.",
		desc: "TLS 1.0 depends on MD5 and SHA-1 in its handshake and on CBC constructions with known attacks. RFC 8996 deprecated it and PCI DSS no longer accepts it.",
		fix:  "Disable TLS 1.0; offer TLS 1.2 and 1.3 only."},
	"tls11": {title: "TLS Version 1.1 Protocol Enabled", sev: "medium",
		syn:  "The service accepts TLS 1.1 connections.",
		desc: "TLS 1.1 lacks modern cipher suites (no AEAD) and was deprecated by RFC 8996; current browsers refuse it.",
		fix:  "Disable TLS 1.1; offer TLS 1.2 and 1.3 only."},
	"no-modern": {title: "No Modern TLS Version Supported", sev: "high",
		syn:  "The service offers neither TLS 1.2 nor TLS 1.3.",
		desc: "Every protocol version it accepts is deprecated or broken, and up-to-date clients cannot connect at all.",
		fix:  "Enable TLS 1.2 and 1.3."},
	"sweet32": {title: "TLS 64-bit Block Cipher Suites Supported (SWEET32)", sev: "medium", cves: []string{"CVE-2016-2183"},
		syn:  "The service accepts cipher suites with a 64-bit block size (3DES, DES, IDEA or RC2).",
		desc: "With a 64-bit block, collisions appear after a few hundred gigabytes on one connection, which lets an attacker recover secrets such as session cookies from long-lived sessions (SWEET32).",
		fix:  "Remove 3DES, DES, IDEA and RC2 cipher suites; prefer AES-GCM and ChaCha20-Poly1305."},
	"rc4": {title: "TLS RC4 Cipher Suites Supported", sev: "medium", cves: []string{"CVE-2013-2566", "CVE-2015-2808"},
		syn:  "The service accepts cipher suites that use the RC4 stream cipher.",
		desc: "RC4's keystream is biased, so repeated plaintext (cookies, passwords) can be recovered from enough captured traffic. RFC 7465 prohibits RC4 in TLS.",
		fix:  "Remove every RC4 cipher suite."},
	"null": {title: "TLS NULL Cipher Suites Supported", sev: "medium",
		syn:  "The service accepts cipher suites that do not encrypt.",
		desc: "A NULL cipher suite authenticates the connection but sends the data in clear text; a client that negotiates one is not protected at all.",
		fix:  "Remove every NULL cipher suite."},
	"anon": {title: "TLS Anonymous Cipher Suites Supported", sev: "medium",
		syn:  "The service accepts cipher suites without server authentication.",
		desc: "Anonymous Diffie-Hellman suites encrypt without proving who the server is, so anyone on the path can impersonate it and read the traffic.",
		fix:  "Remove every anonymous (DH_anon, ECDH_anon) cipher suite."},
	"export": {title: "TLS Export Cipher Suites Supported (FREAK)", sev: "medium", cves: []string{"CVE-2015-0204"},
		syn:  "The service accepts export-grade cipher suites (40- or 56-bit keys).",
		desc: "Export keys can be broken in hours, and a server that offers them lets an attacker downgrade vulnerable clients to them (FREAK).",
		fix:  "Remove every EXPORT cipher suite."},
	"logjam": {title: "TLS Diffie-Hellman Group of 1024 Bits or Less (Logjam)", sev: "medium", cves: []string{"CVE-2015-4000"},
		syn:  "The service uses Diffie-Hellman key exchange with a group of 1024 bits or less.",
		desc: "Small and widely shared Diffie-Hellman groups can be precomputed by a well-resourced attacker, who can then decrypt recorded sessions or downgrade connections (Logjam).",
		fix:  "Use a Diffie-Hellman group of at least 2048 bits, or prefer ECDHE key exchange."},
	"cert-expired": {title: "TLS Certificate Expired", sev: "medium",
		syn:  "The server certificate's validity period has ended.",
		desc: "Clients warn about or refuse the connection, and users who learn to click through warnings will accept an attacker's certificate too.",
		fix:  "Renew the certificate and automate renewal (for example with ACME)."},
	"cert-not-yet-valid": {title: "TLS Certificate Not Yet Valid", sev: "low",
		syn:  "The server certificate's validity period has not started.",
		desc: "Clients reject the certificate; often the server or the issuing system has a wrong clock.",
		fix:  "Check the clocks involved and reissue the certificate with a correct validity period."},
	"cert-expiring": {title: "TLS Certificate Expires Soon", sev: "low",
		syn:  "The server certificate expires within 30 days.",
		desc: "When it expires, clients will show security errors or refuse to connect.",
		fix:  "Renew the certificate and automate renewal (for example with ACME)."},
	"self-signed": {title: "TLS Self-Signed Certificate", sev: "medium",
		syn:  "The server certificate is signed by its own key, not by a certificate authority.",
		desc: "Clients cannot tell this certificate from one an attacker generates, so the connection can be intercepted unless every client pins it.",
		fix:  "Use a certificate issued by a public or internal certificate authority that clients trust."},
	"weak-hash": {title: "TLS Certificate Signed With a Weak Hash", sev: "medium",
		syn:  "The certificate signature uses MD5 or SHA-1.",
		desc: "Collision attacks make MD5 and SHA-1 signatures forgeable, and browsers reject such certificates.",
		fix:  "Reissue the certificate with a SHA-256 or stronger signature."},
	"short-rsa": {title: "TLS Certificate Uses a Short RSA Key", sev: "medium",
		syn:  "The certificate's RSA key is shorter than 2048 bits.",
		desc: "RSA keys under 2048 bits can be factored with feasible resources, which exposes the server's identity and, without forward secrecy, recorded traffic.",
		fix:  "Reissue the certificate with an RSA key of at least 2048 bits or an ECDSA P-256 key."},
}

// tlsIssueFindings lists one finding per weakness of one endpoint, in a stable order.
func tlsIssueFindings(port int, proto string, v tlsView, now time.Time) []Finding {
	var out []Finding
	add := func(key, evidence string) {
		t := tlsIssueText[key]
		out = append(out, Finding{Port: port, Proto: proto, Key: key, Title: t.title, Severity: t.sev, CVEs: t.cves,
			Synopsis: t.syn, Description: t.desc, Remediation: t.fix, Evidence: evidence})
	}
	has := map[string]bool{}
	for _, p := range v.Versions {
		has[p] = true
	}
	accepted := "accepted: " + strings.Join(v.Versions, ", ")
	for _, p := range []struct{ name, key string }{{"SSLv2", "sslv2"}, {"SSLv3", "sslv3"}, {"TLSv1.0", "tls10"}, {"TLSv1.1", "tls11"}} {
		if has[p.name] {
			add(p.key, accepted)
		}
	}
	if len(v.Versions) > 0 && !has["TLSv1.2"] && !has["TLSv1.3"] {
		add("no-modern", accepted)
	}

	if v.Ciphers != nil {
		hits := map[string][]string{}
		var protos []string
		for p := range v.Ciphers {
			protos = append(protos, p)
		}
		sort.Strings(protos)
		for _, p := range protos {
			for _, c := range v.Ciphers[p] {
				line := p + ": " + c.Name
				if c.KexInfo != "" {
					line += " (" + c.KexInfo + ")"
				}
				switch {
				case cipherNull.MatchString(c.Name):
					hits["null"] = append(hits["null"], line)
				case cipherExport.MatchString(c.Name): // before RC4 and DES: export suites are mostly RC4_40 and DES40
					hits["export"] = append(hits["export"], line)
				case cipherRC4.MatchString(c.Name):
					hits["rc4"] = append(hits["rc4"], line)
				case cipher64.MatchString(c.Name):
					hits["sweet32"] = append(hits["sweet32"], line)
				}
				if cipherAnon.MatchString(c.Name) {
					hits["anon"] = append(hits["anon"], line)
				}
				if m := kexDH.FindStringSubmatch(c.KexInfo); m != nil && !strings.Contains(strings.ToUpper(c.Name), "ECDH") {
					if bits, _ := strconv.Atoi(m[1]); bits > 0 && bits <= 1024 {
						hits["logjam"] = append(hits["logjam"], line)
					}
				}
			}
		}
		for _, k := range []string{"sweet32", "rc4", "null", "anon", "export", "logjam"} {
			if len(hits[k]) > 0 {
				add(k, firstLines(strings.Join(hits[k], "\n"), 12))
			}
		}
	}

	subject := v.Subject
	switch {
	case !v.NotAfter.IsZero() && v.NotAfter.Before(now):
		add("cert-expired", fmt.Sprintf("subject %q expired on %s", subject, v.NotAfter.Format("2006-01-02")))
	case !v.NotBefore.IsZero() && v.NotBefore.After(now):
		add("cert-not-yet-valid", fmt.Sprintf("subject %q is valid from %s", subject, v.NotBefore.Format("2006-01-02")))
	case !v.NotAfter.IsZero() && v.NotAfter.Sub(now) < 30*24*time.Hour:
		add("cert-expiring", fmt.Sprintf("subject %q expires %s (%d days)", subject, v.NotAfter.Format("2006-01-02"),
			int(v.NotAfter.Sub(now).Hours()/24)))
	}
	if v.Subject != "" && v.Subject == v.Issuer {
		add("self-signed", fmt.Sprintf("subject and issuer are both %q", v.Subject))
	}
	if a := strings.ToLower(v.SigAlgo); strings.Contains(a, "md5") || strings.Contains(a, "md2") || strings.Contains(a, "sha1") {
		add("weak-hash", fmt.Sprintf("subject %q signature algorithm %s", subject, v.SigAlgo))
	}
	if v.KeyType == "rsa" && v.KeyBits > 0 && v.KeyBits < 2048 {
		add("short-rsa", fmt.Sprintf("subject %q RSA %d bits", subject, v.KeyBits))
	}
	return out
}
