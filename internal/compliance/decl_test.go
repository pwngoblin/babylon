package compliance

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUserAuditRuleControlsReachTheRegistry(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "audits"), 0o700); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("../../docs/examples/audits/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "audits", "e.yaml"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	reg, err := DefaultRegistry(filepath.Join(home, "checks"))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range reg["ORG-SSH-001"] {
		found = found || c == "NIST-800-53:AC-7"
	}
	if !found {
		t.Fatalf("ORG-SSH-001 controls: %v", reg["ORG-SSH-001"])
	}
	// a malformed user rule file must stop the report, not vanish
	os.WriteFile(filepath.Join(home, "audits", "bad.yaml"), []byte("schema: 1\nrules:\n  - id: x\n"), 0o600)
	if _, err := DefaultRegistry(filepath.Join(home, "checks")); err == nil {
		t.Fatal("malformed rule file ignored")
	}
}
