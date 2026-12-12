package native

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"babylon/internal/policy"
)

// Does the certificate chain lead to an authority clients trust? Nmap's ssl-cert shows only the leaf certificate, so
// this takes one handshake per TLS port, keeps the chain the server sends, and verifies it against the system trust
// store. Certificates from a private CA, or a chain missing its intermediate, are what Nessus reports as "SSL
// Certificate Cannot Be Trusted", one of its most common findings on internal networks. Self-signed certificates are
// left to their own finding, and the validity period to the expiry findings.

// trustRoots is the trust store; nil means the operating system's (tests substitute their own).
var trustRoots *x509.CertPool

var tlsTrust = Check{
	ID: "tls-trust", Name: "TLS certificate chain is trusted", Family: "Misconfiguration", Safety: policy.SafetyProbe,
	Needs: func(e *Env) string {
		if len(tlsPorts(e)) == 0 {
			return "no TLS service"
		}
		return ""
	},
	Run: func(e *Env) []Finding {
		var out []Finding
		for _, port := range tlsPorts(e) {
			chain := peerChain(net.JoinHostPort(e.Address, strconv.Itoa(port)))
			if f, ok := trustFinding(chain, trustRoots, e.Now); ok {
				f.Port, f.Proto = port, "tcp"
				out = append(out, f)
			}
		}
		return out
	},
}

// tlsPorts lists every TCP port known to speak TLS: those Nmap's TLS scripts described and those that look like TLS
// by name or port. A STARTTLS port among them gives no chain to a direct handshake and is passed over.
func tlsPorts(e *Env) []int {
	set := map[int]bool{}
	for _, t := range e.TLS {
		if t.Proto == "tcp" {
			set[t.Port] = true
		}
	}
	for _, s := range e.Services {
		if s.Proto != "tcp" {
			continue
		}
		n := strings.ToLower(s.Name)
		if s.Tunnel == "ssl" || strings.Contains(n, "https") || strings.Contains(n, "ssl") || s.Port == 443 || s.Port == 8443 {
			set[s.Port] = true
		}
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

func peerChain(addr string) []*x509.Certificate {
	d := &net.Dialer{Timeout: 4 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // we inspect, not trust
	if err != nil {
		return nil
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates
}

// untrusted reports whether verification failed for want of a trusted root. Go's own verifier says so with
// UnknownAuthorityError; on macOS the platform verifier answers with a plain error ("x509: “Babylon Lab Issuing CA”
// certificate is not trusted", measured on the lab).
func untrusted(err error) bool {
	if err == nil {
		return false
	}
	var ua x509.UnknownAuthorityError
	return errors.As(err, &ua) || strings.HasSuffix(err.Error(), "certificate is not trusted")
}

func selfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignatureFrom(c) == nil
}

// trustFinding judges one chain as the server sent it (leaf first). roots nil means the system trust store.
func trustFinding(chain []*x509.Certificate, roots *x509.CertPool, now time.Time) (Finding, bool) {
	if len(chain) == 0 || selfSigned(chain[0]) {
		return Finding{}, false
	}
	leaf := chain[0]
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	// Judge trust alone: an expired or not yet valid certificate has its own finding.
	at := now
	if at.Before(leaf.NotBefore) || at.After(leaf.NotAfter) {
		at = leaf.NotBefore.Add(time.Minute)
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if !untrusted(err) {
		return Finding{}, false
	}
	ev := []string{fmt.Sprintf("subject: %s", leaf.Subject), fmt.Sprintf("issuer: %s", leaf.Issuer),
		fmt.Sprintf("certificates sent: %d", len(chain))}
	if top := chain[len(chain)-1]; selfSigned(top) && len(chain) > 1 {
		ev = append(ev, fmt.Sprintf("the chain ends at %s, a root the system trust store does not contain", top.Subject))
	} else {
		ev = append(ev, "the chain does not reach a root the system trust store contains (a private CA, or an intermediate the server does not send)")
	}
	return Finding{Key: "untrusted", Title: "TLS Certificate Cannot Be Trusted", Severity: "medium",
		Synopsis: "The server's certificate chain does not lead to a certificate authority clients trust.",
		Description: "Clients cannot tell this certificate from one an attacker presents, so users learn to accept warnings and the " +
			"connection can be intercepted. Common causes are a certificate from a private CA that clients were not given, or a " +
			"server that does not send its intermediate certificate.",
		Remediation: "Use a certificate from a CA the clients trust, or distribute the private CA's root to every client, and " +
			"configure the server to send the full chain (leaf and intermediates).",
		Evidence: strings.Join(ev, "\n")}, true
}
