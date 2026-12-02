package notify

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSMTP is a minimal SMTP server: EHLO, optional STARTTLS, AUTH PLAIN, MAIL/RCPT/DATA/QUIT. It records the session.
type fakeSMTP struct {
	ln               net.Listener
	cert             tls.Certificate
	startTLS         bool // offer STARTTLS
	implicit         bool // TLS from the first byte
	mu               sync.Mutex
	log              []string // commands received
	data             string
	authed           bool
	sawAuthBeforeTLS bool
}

func newFakeSMTP(t *testing.T, startTLS, implicit bool) *fakeSMTP {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	f := &fakeSMTP{cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, startTLS: startTLS, implicit: implicit}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.ln = ln
	t.Cleanup(func() { ln.Close() })
	pool := x509.NewCertPool()
	leaf, _ := x509.ParseCertificate(der)
	pool.AddCert(leaf)
	old := smtpTLS
	smtpTLS = func(host string) *tls.Config {
		return &tls.Config{ServerName: "localhost", RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	t.Cleanup(func() { smtpTLS = old })
	go f.serve()
	return f
}

func (f *fakeSMTP) port() int { return f.ln.Addr().(*net.TCPAddr).Port }

func (f *fakeSMTP) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(c)
	}
}

func (f *fakeSMTP) handle(c net.Conn) {
	defer c.Close()
	tlsOn := false
	if f.implicit {
		c = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{f.cert}})
		tlsOn = true
	}
	r := bufio.NewReader(c)
	w := func(s string) { c.Write([]byte(s + "\r\n")) }
	w("220 fake ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		f.mu.Lock()
		f.log = append(f.log, line)
		f.mu.Unlock()
		up := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(up, "EHLO"):
			ext := "250-fake\r\n250-AUTH PLAIN\r\n"
			if f.startTLS && !tlsOn {
				ext += "250-STARTTLS\r\n"
			}
			c.Write([]byte(ext + "250 8BITMIME\r\n"))
		case up == "STARTTLS":
			w("220 go ahead")
			c = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{f.cert}})
			r = bufio.NewReader(c)
			w = func(s string) { c.Write([]byte(s + "\r\n")) }
			tlsOn = true
		case strings.HasPrefix(up, "AUTH"):
			if !tlsOn {
				f.mu.Lock()
				f.sawAuthBeforeTLS = true
				f.mu.Unlock()
			}
			f.mu.Lock()
			f.authed = true
			f.mu.Unlock()
			w("235 ok")
		case strings.HasPrefix(up, "MAIL"), strings.HasPrefix(up, "RCPT"):
			w("250 ok")
		case up == "DATA":
			w("354 go")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil || l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			f.mu.Lock()
			f.data = b.String()
			f.mu.Unlock()
			w("250 queued")
		case up == "QUIT":
			w("221 bye")
			return
		default:
			w("250 ok")
		}
	}
}

func emailCfg(port int, tlsMode string) *Config {
	c := &Config{Email: &Email{Host: "127.0.0.1", Port: port, TLS: tlsMode, From: "babylon@example.test", To: []string{"ops@example.test", "Sec Team <sec@example.test>"}}, MinSeverity: "high"}
	return c
}

func msg() *Message {
	return &Message{ScanID: 7, Targets: []string{"10.0.0.5"}, NewTotal: 1, Text: "Babylon scan 7: 1 new finding(s)\n- HIGH 10.0.0.5:80: Weak \xc3\xa9 title\n"}
}

func TestEmailOverStartTLSDeliversAnEncodedMessageAfterTLS(t *testing.T) {
	f := newFakeSMTP(t, true, false)
	t.Setenv("BBL_SMTP_PW", "s3cret")
	c := emailCfg(f.port(), "starttls")
	c.Email.Host = "localhost"
	c.Email.Username, c.Email.PasswordEnv = "u", "BBL_SMTP_PW"
	if err := c.Email.send(context.Background(), msg()); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sawAuthBeforeTLS || !f.authed {
		t.Errorf("login must happen, and only after TLS (authed=%v before-tls=%v)", f.authed, f.sawAuthBeforeTLS)
	}
	for _, want := range []string{"Subject: Babylon: 1 new finding(s) in scan 7", "Content-Transfer-Encoding: quoted-printable", "To: ", "sec@example.test"} {
		if !strings.Contains(f.data, want) {
			t.Errorf("message lacks %q:\n%s", want, f.data)
		}
	}
	if strings.Contains(strings.Join(f.log, "\n"), "s3cret") && !strings.Contains(strings.Join(f.log, "\n"), "AUTH") {
		t.Error("password seen outside AUTH")
	}
}

func TestEmailRefusesAServerWithoutSTARTTLS(t *testing.T) {
	f := newFakeSMTP(t, false, false)
	c := emailCfg(f.port(), "starttls")
	c.Email.Host = "localhost"
	err := c.Email.send(context.Background(), msg())
	if err == nil || !strings.Contains(err.Error(), "refusing to send unencrypted") {
		t.Fatalf("err = %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.data != "" {
		t.Error("a message was sent without TLS")
	}
}

func TestEmailImplicitTLS(t *testing.T) {
	f := newFakeSMTP(t, false, true)
	c := emailCfg(f.port(), "implicit")
	c.Email.Host = "localhost"
	if err := c.Email.send(context.Background(), msg()); err != nil {
		t.Fatal(err)
	}
}

func TestEmailHeadersCannotBeInjected(t *testing.T) {
	e := &Email{}
	out := e.render("babylon@example.test", []string{"ops@example.test"}, &Message{ScanID: 1, NewTotal: 1, Text: "x"})
	if strings.Count(out, "\r\nBcc:") != 0 {
		t.Fatal("unexpected header")
	}
	h := (&Email{}).render("a@example.test\r\nBcc: evil@example.test", []string{"b@example.test"}, &Message{Text: "x"})
	if strings.Contains(h, "\r\nBcc:") {
		t.Errorf("a line break in a header value created a new header:\n%s", h)
	}
}

func TestEmailConfigValidation(t *testing.T) {
	good := func() *Email {
		return &Email{Host: "smtp.example.test", From: "a@example.test", To: []string{"b@example.test"}}
	}
	e := good()
	if err := e.validate(); err != nil || e.Port != 587 || e.TLS != "starttls" {
		t.Fatalf("defaults: %v %+v", err, e)
	}
	e = good()
	e.TLS = "implicit"
	_ = e.validate()
	if e.Port != 465 {
		t.Errorf("implicit default port = %d", e.Port)
	}
	for name, mod := range map[string]func(*Email){
		"plaintext":       func(e *Email) { e.TLS = "none" },
		"no recipients":   func(e *Email) { e.To = nil },
		"bad from":        func(e *Email) { e.From = "not an address" },
		"user no pw env":  func(e *Email) { e.Username = "u" },
		"bad port":        func(e *Email) { e.Port = 70000 },
		"host with slash": func(e *Email) { e.Host = "a/b" },
	} {
		e := good()
		mod(e)
		if err := e.validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	_ = strconv.Itoa
}

func TestEmptyPasswordEnvIsAnError(t *testing.T) {
	t.Setenv("BBL_SMTP_PW", "")
	c := emailCfg(1, "starttls")
	c.Email.Username, c.Email.PasswordEnv = "u", "BBL_SMTP_PW"
	if err := c.Email.send(context.Background(), msg()); err == nil || !strings.Contains(err.Error(), "BBL_SMTP_PW") {
		t.Fatalf("err = %v", err)
	}
}
