package native

import (
	"crypto/rsa"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"babylon/internal/policy"
)

// sshRSAProbe fills a gap in Nmap's ssh-hostkey: it asks only for the "ssh-rsa" host key algorithm, which OpenSSH 8.8
// and later no longer advertise (RSA keys are offered as rsa-sha2-256/512 only), so on every current OpenSSH the RSA
// host key is never read and a short one goes unreported. Found by a live lab scan (2026-12-12).
//
// The probe runs one SSH handshake per SSH port where ssh-hostkey listed no RSA key, offering the RSA algorithms, and
// stops in the host-key callback: no authentication is attempted, no user name is tried.
var sshRSAProbe = Check{
	ID: "ssh-rsa-hostkey-probe", Name: "SSH RSA host key length (servers Nmap cannot read)", Family: "Misconfiguration",
	Safety: policy.SafetyProbe,
	Needs: func(e *Env) string {
		if len(sshPortsWithoutRSA(e)) == 0 {
			return "no SSH service whose RSA host key Nmap could not read"
		}
		return ""
	},
	Run: func(e *Env) []Finding {
		var out []Finding
		for _, port := range sshPortsWithoutRSA(e) {
			bits, fp, ok := fetchRSAHostKey(net.JoinHostPort(e.Address, strconv.Itoa(port)))
			if !ok || bits >= 2048 {
				continue
			}
			out = append(out, shortHostKeyFinding(port, "tcp", fmt.Sprintf("host key: %d-bit RSA (%s), read by an SSH handshake offering rsa-sha2-512/rsa-sha2-256", bits, fp)))
		}
		return out
	},
}

// sshPortsWithoutRSA lists SSH ports where ssh-hostkey did not report an RSA key (it ran and missed it, or did not run).
func sshPortsWithoutRSA(e *Env) []int {
	var ports []int
	for _, s := range e.Services {
		if s.Proto != "tcp" || !strings.EqualFold(s.Name, "ssh") {
			continue
		}
		out, _ := e.Script(s.Port, s.Proto, "ssh-hostkey")
		if strings.Contains(out, "(RSA)") {
			continue // Nmap read it; ssh-keys judges it
		}
		ports = append(ports, s.Port)
	}
	return ports
}

var errHostKeyRead = errors.New("host key read; handshake stopped before authentication")

// fetchRSAHostKey returns the RSA host key's size and SHA-256 fingerprint, or ok=false when the server offers no RSA key.
func fetchRSAHostKey(addr string) (bits int, fingerprint string, ok bool) {
	c, err := net.DialTimeout("tcp", addr, 4*time.Second)
	if err != nil {
		return 0, "", false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	var key ssh.PublicKey
	cfg := &ssh.ClientConfig{
		User:              "babylon-hostkey-probe",
		HostKeyAlgorithms: []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA},
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			key = k
			return errHostKeyRead
		},
		Timeout: 10 * time.Second,
	}
	_, _, _, _ = ssh.NewClientConn(c, addr, cfg)
	if key == nil {
		return 0, "", false
	}
	ck, isCrypto := key.(ssh.CryptoPublicKey)
	if !isCrypto {
		return 0, "", false
	}
	pub, isRSA := ck.CryptoPublicKey().(*rsa.PublicKey)
	if !isRSA {
		return 0, "", false
	}
	return pub.N.BitLen(), ssh.FingerprintSHA256(key), true
}
