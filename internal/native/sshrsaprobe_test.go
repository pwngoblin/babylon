package native

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"

	"babylon/internal/store"
)

// sshServer serves SSH handshakes with one RSA host key of the given size and counts authentication attempts.
func sshServer(t *testing.T, bits int) (port int, authTries *atomic.Int32) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	tries := &atomic.Int32{}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			tries.Add(1)
			return nil, ssh.ErrNoAuth
		},
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			tries.Add(1)
			return nil, ssh.ErrNoAuth
		},
		AuthLogCallback: func(_ ssh.ConnMetadata, method string, _ error) {
			if method != "none" {
				tries.Add(1)
			}
		},
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _, _, _ = ssh.NewServerConn(c, cfg)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, tries
}

func sshProbeEnv(port int, hostkeyOut string) *Env {
	e := &Env{Address: "127.0.0.1", KB: map[string]json.RawMessage{},
		Services: []store.ServiceInfo{{Address: "127.0.0.1", Port: port, Proto: "tcp", Name: "ssh", Product: "OpenSSH", Version: "9.7"}}}
	if hostkeyOut != "" {
		raw, _ := json.Marshal(hostkeyOut)
		e.KB[store.ScriptKey(port, "tcp", "ssh-hostkey")] = raw
	}
	return e
}

func TestSSHRSAProbeReadsWhatNmapCannot(t *testing.T) {
	port, tries := sshServer(t, 1024)
	// Nmap's ssh-hostkey printed nothing (OpenSSH 9.7 offers RSA only as rsa-sha2-*).
	e := sshProbeEnv(port, "")
	if why := sshRSAProbe.Needs(e); why != "" {
		t.Fatalf("needs: %s", why)
	}
	got := sshRSAProbe.Run(e)
	if len(got) != 1 || got[0].Key != "short-hostkey" || got[0].Port != port || !strings.Contains(got[0].Evidence, "1024-bit RSA (SHA256:") {
		t.Fatalf("got %+v", got)
	}
	if n := tries.Load(); n != 0 {
		t.Errorf("the probe tried to authenticate %d times", n)
	}
}

func TestSSHRSAProbeLongKeyAndNmapCovered(t *testing.T) {
	port, _ := sshServer(t, 3072)
	if got := sshRSAProbe.Run(sshProbeEnv(port, "")); len(got) != 0 {
		t.Errorf("3072-bit key reported: %+v", got)
	}
	// Where ssh-hostkey already listed an RSA key, ssh-keys judges it: the probe does not run there (no duplicate).
	if why := sshRSAProbe.Needs(sshProbeEnv(port, "\n  1024 aa:bb:cc (RSA)\n  256 dd:ee (ED25519)")); why == "" {
		t.Error("probe would duplicate ssh-keys")
	}
	if bits, _, ok := fetchRSAHostKey("127.0.0.1:" + strconv.Itoa(port)); !ok || bits != 3072 {
		t.Errorf("bits=%d ok=%v", bits, ok)
	}
}
