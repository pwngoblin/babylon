package report

import (
	"bytes"
	"strings"
	"testing"
)

func TestEncryptRoundTripAndTamperDetection(t *testing.T) {
	plain := []byte("# Report\n10.0.0.5 has CVE-2021-41773\n")
	blob, err := Encrypt(plain, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, []byte("10.0.0.5")) || bytes.Contains(blob, []byte("CVE-2021")) {
		t.Fatal("plaintext visible in the encrypted file")
	}
	again, _ := Encrypt(plain, "correct horse battery")
	if bytes.Equal(blob, again) {
		t.Fatal("two encryptions of the same report are identical (salt/nonce reuse)")
	}
	got, err := Decrypt(blob, "correct horse battery")
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("round trip: %q %v", got, err)
	}
	if _, err := Decrypt(blob, "wrong passphrase!!"); err != ErrWrongPassphrase {
		t.Errorf("wrong passphrase: %v", err)
	}
	for i := range blob { // flip one bit anywhere: header, salt, nonce, ciphertext or tag
		bad := append([]byte(nil), blob...)
		bad[i] ^= 1
		if _, err := Decrypt(bad, "correct horse battery"); err == nil {
			t.Fatalf("flipping byte %d went unnoticed", i)
		}
	}
	if _, err := Decrypt(blob[:len(blob)-1], "correct horse battery"); err == nil {
		t.Error("truncated file accepted")
	}
	if _, err := Decrypt([]byte("hello"), "x"); err == nil || !strings.Contains(err.Error(), "not a Babylon") {
		t.Errorf("garbage: %v", err)
	}
	if _, err := Encrypt(plain, "short"); err == nil {
		t.Error("short passphrase accepted")
	}
}
