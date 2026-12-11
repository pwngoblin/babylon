package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExampleDeclRulesPassTheirFixtures(t *testing.T) {
	data, err := os.ReadFile("../../docs/examples/audits/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	rules, err := ParseDecl(data, "example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 5 {
		t.Fatalf("rules = %d", len(rules))
	}
}

const declHead = "schema: 1\nrules:\n  - id: T-ONE-001\n    title: t\n    severity: low\n    synopsis: s\n    remediation: r\n"

func declWith(body string) []byte { return []byte(declHead + body) }

const okTests = "    tests:\n      - {name: a, expect: pass, facts: {sysctl: {k: \"1\"}}}\n      - {name: b, expect: fail, facts: {sysctl: {k: \"0\"}}}\n"

func TestDeclRejectsMalformedRules(t *testing.T) {
	cfg := "    kind: config\n    source: sysctl\n    key: k\n"
	cases := map[string]string{
		"unknown key":      cfg + "    op: eq\n    value: \"1\"\n    bogus: 1\n" + okTests,
		"bad source":       "    kind: config\n    source: shadow\n    key: k\n    op: eq\n    value: \"1\"\n" + okTests,
		"bad op":           cfg + "    op: regex\n    value: \"1\"\n" + okTests,
		"non numeric le":   cfg + "    op: le\n    value: abc\n" + okTests,
		"in without list":  cfg + "    op: in\n    value: \"1\"\n" + okTests,
		"present value":    cfg + "    op: present\n    value: \"1\"\n" + okTests,
		"no fail fixture":  cfg + "    op: eq\n    value: \"1\"\n    tests:\n      - {name: a, expect: pass, facts: {sysctl: {k: \"1\"}}}\n",
		"wrong fixture":    cfg + "    op: eq\n    value: \"1\"\n    tests:\n      - {name: a, expect: pass, facts: {sysctl: {k: \"0\"}}}\n      - {name: b, expect: fail, facts: {sysctl: {k: \"0\"}}}\n",
		"package and cfg":  "    kind: package\n    package: x\n    fixed: \"1\"\n    source: sysctl\n" + okTests,
		"fixed+forbidden":  "    kind: package\n    package: x\n    fixed: \"1\"\n    forbidden: true\n" + okTests,
		"bad kind":         "    kind: shell\n" + okTests,
		"bad control":      cfg + "    op: eq\n    value: \"1\"\n    controls: [AC-17]\n" + okTests,
		"builtin id clash": "",
	}
	delete(cases, "builtin id clash")
	for name, body := range cases {
		if _, err := ParseDecl(declWith(body), name); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseDecl([]byte(strings.Replace(string(declWith(cfg+"    op: eq\n    value: \"1\"\n"+okTests)), "T-ONE-001", "SSH-001", 1)), "x"); err == nil {
		t.Error("built-in id clash accepted")
	}
	if _, err := ParseDecl([]byte("schema: 2\nrules: []\n"), "x"); err == nil {
		t.Error("wrong schema accepted")
	}
	if _, err := ParseDecl(declWith(cfg+"    op: eq\n    value: \"1\"\n"+okTests), "ok"); err != nil {
		t.Errorf("valid rule rejected: %v", err)
	}
}

func rule(t *testing.T, body string) *DeclRule {
	t.Helper()
	rs, err := ParseDecl(declWith(body), "t")
	if err != nil {
		t.Fatal(err)
	}
	return &rs[0]
}

func TestDeclUnknownIsNeverPass(t *testing.T) {
	r := rule(t, "    kind: config\n    source: sshd\n    key: maxauthtries\n    op: le\n    value: \"4\"\n    tests:\n      - {name: a, expect: pass, facts: {sshd: {maxauthtries: [\"2\"]}}}\n      - {name: b, expect: fail, facts: {sshd: {maxauthtries: [\"9\"]}}}\n")
	// no sshd facts at all
	if res := r.Eval(&Facts{}); res.Status != Unknown {
		t.Errorf("no sshd data: %v", res)
	}
	// sshd_config only: a missing key means the default, which is unknown
	if res := r.Eval(&Facts{SSHD: map[string][]string{"port": {"22"}}, SSHDSrc: "sshd_config"}); res.Status != Unknown {
		t.Errorf("default from file: %v", res)
	}
	// effective config without the key: still unknown for a comparison
	if res := r.Eval(&Facts{SSHD: map[string][]string{"port": {"22"}}, SSHDSrc: "sshd -T"}); res.Status != Unknown {
		t.Errorf("missing key: %v", res)
	}
	// non-numeric value
	if res := r.Eval(&Facts{SSHD: map[string][]string{"maxauthtries": {"six"}}, SSHDSrc: "sshd -T"}); res.Status != Unknown {
		t.Errorf("non-numeric: %v", res)
	}
	// sysctl key the audit does not collect
	sy := rule(t, "    kind: config\n    source: sysctl\n    key: k\n    op: eq\n    value: \"1\"\n"+okTests)
	if res := sy.Eval(&Facts{Sysctl: map[string]string{"other": "1"}}); res.Status != Unknown {
		t.Errorf("uncollected sysctl: %v", res)
	}
	// absent op on a readable file passes
	ab := rule(t, "    kind: config\n    source: login_defs\n    key: ENCRYPT_METHOD_OLD\n    op: absent\n    tests:\n      - {name: a, expect: pass, facts: {login_defs: {X: \"1\"}}}\n      - {name: b, expect: fail, facts: {login_defs: {ENCRYPT_METHOD_OLD: \"1\"}}}\n")
	if res := ab.Eval(&Facts{}); res.Status != Unknown {
		t.Errorf("absent on unreadable file: %v", res)
	}
}

func TestDeclPackageUsesDistroVersionOrder(t *testing.T) {
	r := rule(t, "    kind: package\n    package: openssl\n    fixed: \"3.0.2-0ubuntu1.15\"\n    tests:\n      - {name: a, expect: pass, facts: {os: ubuntu, os_version: \"22.04\", packages: [{name: openssl, version: \"3.0.2-0ubuntu1.15\"}]}}\n      - {name: b, expect: fail, facts: {os: ubuntu, os_version: \"22.04\", packages: [{name: openssl, version: \"3.0.2-0ubuntu1.10\"}]}}\n      - {name: c, expect: unknown, facts: {os: arch, packages: [{name: openssl, version: \"3\"}]}}\n")
	ubuntu := OSInfo{ID: "ubuntu", VersionID: "22.04"}
	// A Debian epoch outranks the plain version: naive string or semver comparison would call this old.
	if res := r.Eval(&Facts{OS: ubuntu, Packages: []Package{{Name: "openssl", Version: "1:1.0-1"}}}); res.Status != Pass {
		t.Errorf("epoch: %v", res)
	}
	if res := r.Eval(&Facts{OS: ubuntu}); res.Status != Unknown {
		t.Errorf("no package list: %v", res)
	}
	ib := rule(t, "    kind: package\n    package: foo\n    introduced: \"2.0-1\"\n    fixed: \"2.5-1\"\n    scheme: rpm\n    tests:\n      - {name: a, expect: pass, facts: {packages: [{name: foo, version: \"1.0-1\"}]}}\n      - {name: b, expect: fail, facts: {packages: [{name: foo, version: \"2.1-1\"}]}}\n")
	if res := ib.Eval(&Facts{Packages: []Package{{Name: "foo", Version: "3.0-1"}}}); res.Status != Pass {
		t.Errorf("above fixed: %v", res)
	}
}

func TestDeclDirLoadFailsOnMalformedAndDuplicate(t *testing.T) {
	dir := t.TempDir()
	builtin, err := BuiltinDecl()
	if err != nil || len(builtin) < 50 {
		t.Fatalf("built-in rules: %d %v", len(builtin), err)
	}
	if rs, err := LoadDeclDir(filepath.Join(dir, "missing")); err != nil || len(rs) != len(builtin) {
		t.Fatalf("missing dir: %d rules, %v", len(rs), err)
	}
	good := declWith("    kind: config\n    source: sysctl\n    key: k\n    op: eq\n    value: \"1\"\n" + okTests)
	os.WriteFile(filepath.Join(dir, "a.yaml"), good, 0o600)
	if rs, err := LoadDeclDir(dir); err != nil || len(rs) != len(builtin)+1 {
		t.Fatalf("good: %d %v", len(rs), err)
	}
	os.WriteFile(filepath.Join(dir, "b.yaml"), good, 0o600)
	if _, err := LoadDeclDir(dir); err == nil {
		t.Fatal("duplicate id across files accepted")
	}
	os.Remove(filepath.Join(dir, "b.yaml"))
	os.WriteFile(filepath.Join(dir, "c.yaml"), []byte("schema: 1\nrules:\n  - id: bad\n"), 0o600)
	if _, err := LoadDeclDir(dir); err == nil {
		t.Fatal("malformed file must fail the load, not be skipped")
	}
}

// A declarative rule can only read facts: the interpreter must not add a command to the allowlist.
func TestDeclAddsNoCommands(t *testing.T) {
	before := len(AllowedCommands())
	data, _ := os.ReadFile("../../docs/examples/audits/example.yaml")
	if _, err := ParseDecl(data, "e"); err != nil {
		t.Fatal(err)
	}
	if len(AllowedCommands()) != before {
		t.Fatal("loading rules changed the command allowlist")
	}
}
