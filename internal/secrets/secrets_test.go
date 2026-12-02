package secrets

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSetGetClearRoundTripWithOwnerOnlyFile(t *testing.T) {
	home := filepath.Join(t.TempDir(), "h")
	t.Setenv("NVD_API_KEY", "")
	if v, src := Get(home, NVDAPIKey); v != "" || src != None {
		t.Fatalf("empty home: %q %q", v, src)
	}
	if err := Set(home, NVDAPIKey, "  abcd-1234-efgh-5678\n"); err != nil {
		t.Fatal(err)
	}
	if v, src := Get(home, NVDAPIKey); v != "abcd-1234-efgh-5678" || src != FromFile {
		t.Fatalf("got %q %q", v, src)
	}
	if fi, err := os.Stat(File(home)); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Fatalf("secrets file must be 0600: %v %v", fi, err)
	}
	if err := Clear(home, NVDAPIKey); err != nil {
		t.Fatal(err)
	}
	if v, _ := Get(home, NVDAPIKey); v != "" {
		t.Fatalf("still set after clear: %q", v)
	}
}

func TestEnvironmentWinsOverTheFile(t *testing.T) {
	home := t.TempDir()
	_ = Set(home, NVDAPIKey, "from-the-file-1234")
	t.Setenv("NVD_API_KEY", "from-env-5678")
	if v, src := Get(home, NVDAPIKey); v != "from-env-5678" || src != FromEnv {
		t.Fatalf("got %q %q", v, src)
	}
}

// The store must never become a place for target credentials.
func TestOnlyServiceKeysCanBeStored(t *testing.T) {
	home := t.TempDir()
	for _, name := range []string{"ssh_password", "winrm_password", "db_password", "password", "", "NVD_API_KEY"} {
		if err := Set(home, name, "secret-value-123"); err == nil {
			t.Errorf("%q was accepted", name)
		}
	}
	if len(allowed) != 1 {
		t.Errorf("allowed = %v: adding a name here is a decision, not a refactor", allowed)
	}
	if _, err := os.Stat(File(home)); err == nil {
		t.Error("a refused Set must not create the file")
	}
}

func TestRejectsEmptyAndMultilineValues(t *testing.T) {
	home := t.TempDir()
	for _, v := range []string{"", "   ", "a\nb", "a\x00b"} {
		if err := Set(home, NVDAPIKey, v); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
}

func TestMaskNeverShowsTheKey(t *testing.T) {
	k := "abcd-1234-efgh-5678"
	m := Mask(k)
	if strings.Contains(m, "abcd") || !strings.HasSuffix(m, "5678)") {
		t.Errorf("mask = %q", m)
	}
	if Mask("short") != "set" {
		t.Error("short values must not be partly shown")
	}
}
