package native

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"strconv"
	"strings"
	"time"

	"babylon/internal/policy"
	"babylon/internal/store"
)

// Direct TLS probe: one ClientHello per protocol version (TLS 1.0 to 1.3), then
// a look at the certificate the server presents. This is what any browser does;
// no application data is sent. It complements Nmap's ssl-enum-ciphers by working
// without NSE and by checking things Nmap's output does not give us directly.

var tlsVersions = []struct {
	id   uint16
	name string
}{
	{tls.VersionTLS10, "TLS 1.0"}, {tls.VersionTLS11, "TLS 1.1"}, {tls.VersionTLS12, "TLS 1.2"}, {tls.VersionTLS13, "TLS 1.3"},
}

// TLSFacts is what the probe learned about one endpoint.
type TLSFacts struct {
	Versions []string // supported protocol versions, oldest first
	Cert     *x509.Certificate
}

func probeTLS(addr string) (TLSFacts, bool) {
	var f TLSFacts
	for _, v := range tlsVersions {
		d := &net.Dialer{Timeout: 4 * time.Second}
		conn, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{
			MinVersion: v.id, MaxVersion: v.id, InsecureSkipVerify: true, //nolint:gosec // we inspect, not trust
		})
		if err != nil {
			continue
		}
		f.Versions = append(f.Versions, v.name)
		if st := conn.ConnectionState(); f.Cert == nil && len(st.PeerCertificates) > 0 {
			f.Cert = st.PeerCertificates[0]
		}
		conn.Close()
	}
	return f, len(f.Versions) > 0
}

func weakSigAlg(a x509.SignatureAlgorithm) bool {
	switch a {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1:
		return true
	}
	return false
}

// tlsFindings turns probe facts into findings. now is injectable for tests.
func tlsFindings(port int, f TLSFacts, now time.Time) []Finding {
	v := tlsView{}
	for _, name := range f.Versions {
		v.Versions = append(v.Versions, "TLSv"+strings.TrimPrefix(name, "TLS ")) // "TLS 1.0" -> Nmap's "TLSv1.0"
	}
	if c := f.Cert; c != nil {
		v.Subject, v.Issuer = c.Subject.String(), c.Issuer.String()
		v.NotBefore, v.NotAfter = c.NotBefore, c.NotAfter
		if weakSigAlg(c.SignatureAlgorithm) {
			v.SigAlgo = c.SignatureAlgorithm.String()
		}
		if k, ok := c.PublicKey.(interface{ Size() int }); ok && c.PublicKeyAlgorithm == x509.RSA {
			v.KeyType, v.KeyBits = "rsa", k.Size()*8
		}
	}
	return tlsIssueFindings(port, "tcp", v, now)
}

// tlsTarget is a TLS port to probe. certOnly marks a port whose protocols Nmap described but whose certificate it did
// not (ssl-cert is silent when the server picks an anonymous suite): only certificate findings come from the probe.
type tlsTarget struct {
	store.ServiceInfo
	certOnly bool
}

// certKeys are the tlsIssueFindings keys that judge the certificate rather than protocols or ciphers.
var certKeys = map[string]bool{"cert-expired": true, "cert-not-yet-valid": true, "cert-expiring": true, "self-signed": true, "weak-hash": true, "short-rsa": true}

// tlsServices lists TLS ports Nmap's scripts did not fully describe: tls-weakness reports what Nmap saw, and probing
// it again would report every weakness twice.
func tlsServices(e *Env) []tlsTarget {
	protos, cert := map[int]bool{}, map[int]bool{}
	for _, t := range e.TLS {
		if t.Proto != "tcp" {
			continue
		}
		if len(t.Protocols) > 0 {
			protos[t.Port] = true
		}
		if t.Subject != "" {
			cert[t.Port] = true
		}
	}
	var out []tlsTarget
	for _, s := range e.Services {
		if s.Proto != "tcp" || cert[s.Port] {
			continue
		}
		n := strings.ToLower(s.Name)
		if s.Tunnel == "ssl" || strings.Contains(n, "https") || strings.Contains(n, "ssl") || s.Port == 443 || s.Port == 8443 {
			out = append(out, tlsTarget{s, protos[s.Port]})
		}
	}
	return out
}

var tlsProbe = Check{
	ID: "tls-probe", Name: "TLS protocol and certificate probe", Family: "Misconfiguration", Safety: policy.SafetyProbe,
	Needs: func(e *Env) string {
		if len(tlsServices(e)) == 0 {
			return "no TLS service"
		}
		return ""
	},
	Run: func(e *Env) []Finding {
		var out []Finding
		for _, s := range tlsServices(e) {
			if f, ok := probeTLS(net.JoinHostPort(e.Address, strconv.Itoa(s.Port))); ok {
				for _, x := range tlsFindings(s.Port, f, e.Now) {
					if !s.certOnly || certKeys[x.Key] {
						out = append(out, x)
					}
				}
			}
		}
		return out
	},
}
