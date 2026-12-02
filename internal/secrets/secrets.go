// Package secrets stores the few service keys Babylon may keep on disk, in <home>/secrets.json (mode 0600).
//
// This is deliberately NOT a general credential store. Credentials for scanned targets (SSH, WinRM, database
// passwords) are never stored by Babylon: they come from environment variables per scan. Only the names in allowed may
// be saved here, and a test pins that list. The file lives in the data directory (~/.babylon), outside any repository,
// so git never sees it; it is also left out of `babylon backup` (which copies a fixed list of files).
package secrets

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// NVDAPIKey is the NVD (nvd.nist.gov) rate-limit key: a service key, not a login to anything that is scanned.
const NVDAPIKey = "nvd_api_key"

// allowed is every name that may be stored. Keep it to service keys; never add a target credential.
var allowed = map[string]string{NVDAPIKey: "NVD_API_KEY"}

// File is the path of the secrets file under home.
func File(home string) string { return filepath.Join(home, "secrets.json") }

// Source says where a value came from.
type Source string

const (
	FromEnv  Source = "environment variable"
	FromFile Source = "secrets file"
	None     Source = ""
)

func read(home string) map[string]string {
	m := map[string]string{}
	b, err := os.ReadFile(File(home))
	if err != nil {
		return m
	}
	_ = json.Unmarshal(b, &m)
	return m
}

// Get returns the value for name: the environment variable wins over the file, so CI and one-off runs can override.
func Get(home, name string) (string, Source) {
	env, ok := allowed[name]
	if !ok {
		return "", None
	}
	if v := strings.TrimSpace(os.Getenv(env)); v != "" {
		return v, FromEnv
	}
	if v := strings.TrimSpace(read(home)[name]); v != "" {
		return v, FromFile
	}
	return "", None
}

// Set stores a value atomically with owner-only permissions.
func Set(home, name, value string) error {
	if _, ok := allowed[name]; !ok {
		return fmt.Errorf("%q cannot be stored: only service keys can be saved, never credentials for scanned targets", name)
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return errors.New("empty value")
	}
	if strings.ContainsAny(value, "\r\n\x00") {
		return errors.New("the value must be a single line")
	}
	m := read(home)
	m[name] = value
	return write(home, m)
}

// Clear removes a stored value (an environment variable is not affected).
func Clear(home, name string) error {
	if _, ok := allowed[name]; !ok {
		return fmt.Errorf("unknown secret %q", name)
	}
	m := read(home)
	delete(m, name)
	return write(home, m)
}

func write(home string, m map[string]string) error {
	if err := os.MkdirAll(home, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(home, ".secrets-*") // CreateTemp makes the file 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmp.Name(), 0o600)
	return os.Rename(tmp.Name(), File(home))
}

// Mask shows enough of a key to recognise it and nothing usable: "set (ends ab12)".
func Mask(v string) string {
	if len(v) < 8 {
		return "set"
	}
	return "set (ends " + v[len(v)-4:] + ")"
}
