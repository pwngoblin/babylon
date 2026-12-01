package report

import (
	"crypto/rand"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/scrypt"
)

// Optional report encryption: a report holds hosts, versions and weaknesses, which is what an attacker wants.
// Format: "BBLENC1" | salt(16) | nonce(24) | XChaCha20-Poly1305(report), key = scrypt(passphrase, salt, N=2^15, r=8, p=1).
// The header is authenticated as associated data, so truncating or editing it fails decryption. A passphrase is
// the only secret; it comes from an environment variable, like every other secret in Babylon.

const (
	encMagic     = "BBLENC1"
	encSaltLen   = 16
	MinPassphase = 12
)

// ErrWrongPassphrase is returned for a wrong passphrase or a damaged file (they are indistinguishable by design).
var ErrWrongPassphrase = errors.New("cannot decrypt: wrong passphrase or damaged file")

func deriveKey(pass string, salt []byte) ([]byte, error) {
	return scrypt.Key([]byte(pass), salt, 1<<15, 8, 1, chacha20poly1305.KeySize)
}

// Encrypt seals data under the passphrase.
func Encrypt(data []byte, passphrase string) ([]byte, error) {
	if len(passphrase) < MinPassphase {
		return nil, fmt.Errorf("the passphrase must be at least %d characters", MinPassphase)
	}
	salt := make([]byte, encSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	key, err := deriveKey(passphrase, salt)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	header := append(append([]byte(encMagic), salt...), nonce...)
	return aead.Seal(header, nonce, data, header), nil
}

// Decrypt opens a file made by Encrypt.
func Decrypt(blob []byte, passphrase string) ([]byte, error) {
	hl := len(encMagic) + encSaltLen + chacha20poly1305.NonceSizeX
	if len(blob) < hl+chacha20poly1305.Overhead || string(blob[:len(encMagic)]) != encMagic {
		return nil, errors.New("not a Babylon encrypted report")
	}
	salt := blob[len(encMagic) : len(encMagic)+encSaltLen]
	nonce := blob[len(encMagic)+encSaltLen : hl]
	key, err := deriveKey(passphrase, salt)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	out, err := aead.Open(nil, nonce, blob[hl:], blob[:hl])
	if err != nil {
		return nil, ErrWrongPassphrase
	}
	return out, nil
}
