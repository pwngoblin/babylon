package native

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func mkCert(t *testing.T, cn string, isCA bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, notAfter time.Time) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: notAfter, IsCA: isCA, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	if parent == nil {
		parent, parentKey = tpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, key
}

func TestTrustFinding(t *testing.T) {
	now := time.Now()
	year := now.Add(365 * 24 * time.Hour)
	root, rootKey := mkCert(t, "Lab Root CA", true, nil, nil, year)
	inter, interKey := mkCert(t, "Lab Issuing CA", true, root, rootKey, year)
	leaf, _ := mkCert(t, "app.lab", false, inter, interKey, year)

	trusted := x509.NewCertPool()
	trusted.AddCert(root)
	empty := x509.NewCertPool()

	if _, ok := trustFinding([]*x509.Certificate{leaf, inter}, trusted, now); ok {
		t.Error("a full chain to a trusted root is fine")
	}
	f, ok := trustFinding([]*x509.Certificate{leaf, inter, root}, empty, now)
	if !ok || f.Key != "untrusted" || !strings.Contains(f.Evidence, "Lab Root CA") {
		t.Fatalf("private CA: %+v", f)
	}
	// The server leaves out its intermediate: clients cannot build the chain even though they trust the root.
	if f, ok := trustFinding([]*x509.Certificate{leaf}, trusted, now); !ok || !strings.Contains(f.Evidence, "intermediate") {
		t.Fatalf("missing intermediate: %+v ok=%v", f, ok)
	}
	// Self-signed has its own finding.
	if _, ok := trustFinding([]*x509.Certificate{root}, empty, now); ok {
		t.Error("self-signed is reported elsewhere")
	}
	// An expired certificate from a trusted CA is an expiry problem, not a trust problem.
	old, _ := mkCert(t, "old.lab", false, inter, interKey, now.Add(-time.Hour))
	if _, ok := trustFinding([]*x509.Certificate{old, inter}, trusted, now); ok {
		t.Error("expiry must not be reported as distrust")
	}
	if _, ok := trustFinding(nil, trusted, now); ok {
		t.Error("no chain, no claim")
	}
}

func TestUntrustedErrorForms(t *testing.T) {
	if !untrusted(errors.New("x509: “Babylon Lab Issuing CA” certificate is not trusted")) {
		t.Error("macOS platform verifier form")
	}
	if !untrusted(x509.UnknownAuthorityError{}) {
		t.Error("Go verifier form")
	}
	if untrusted(nil) || untrusted(errors.New("x509: certificate has expired or is not yet valid")) {
		t.Error("other failures are not distrust")
	}
}
