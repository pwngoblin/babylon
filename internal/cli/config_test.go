package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"babylon/internal/secrets"
)

func runConfig(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	cmd := newConfigCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetIn(strings.NewReader(stdin))
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestConfigSetShowClearNeverPrintsTheKey(t *testing.T) {
	home := filepath.Join(t.TempDir(), "h")
	t.Setenv("NVD_API_KEY", "")
	key := "0f8e7d6c-1234-4abc-9def-aabbccdd5566"
	out, err := runConfig(t, key+"\n", "set-nvd-key", "--stdin", "--home", home)
	if err != nil || strings.Contains(out, "0f8e7d6c") || !strings.Contains(out, "ends 5566") {
		t.Fatalf("set: %v %q", err, out)
	}
	if b, _ := os.ReadFile(secrets.File(home)); !strings.Contains(string(b), key) {
		t.Fatal("the key must be in the secrets file")
	}
	out, err = runConfig(t, "", "show", "--home", home)
	if err != nil || strings.Contains(out, "0f8e7d6c") || !strings.Contains(out, "secrets file") {
		t.Fatalf("show: %v %q", err, out)
	}
	if _, err = runConfig(t, "", "clear-nvd-key", "--home", home); err != nil {
		t.Fatal(err)
	}
	out, _ = runConfig(t, "", "show", "--home", home)
	if !strings.Contains(out, "not set") {
		t.Fatalf("after clear: %q", out)
	}
}

func TestConfigSetRefusesEmptyInput(t *testing.T) {
	home := t.TempDir()
	if _, err := runConfig(t, "\n", "set-nvd-key", "--stdin", "--home", home); err == nil {
		t.Fatal("an empty key must be refused")
	}
	if _, err := os.Stat(secrets.File(home)); err == nil {
		t.Fatal("no file for a refused key")
	}
}
