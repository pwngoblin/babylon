package fleet

import (
	"strings"
	"testing"
)

const good = `
version: 1
groups:
  - name: linux-servers
    targets: [10.0.0.0/28, web1.lab]
    ssh: {user: audit, password_env: LINUX_PW, sudo: true}
    criticality: high
  - name: gaming-pc
    targets: [192.168.88.111]
    assume_up: true
    timing: polite
    fragile: true
    winrm: {user: scanner, password_env: WIN_PW, insecure_tls: true}
  - name: edge
    targets: [10.9.0.1]
`

func TestParseGoodInventory(t *testing.T) {
	f, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Groups) != 3 {
		t.Fatalf("groups = %d", len(f.Groups))
	}
	if g := f.Groups[0]; g.EffectiveTemplate() != "credentialed" || g.Addresses() != nil && len(g.Addresses()) != 0 {
		t.Errorf("linux group: template %q addresses %v (a CIDR and a hostname are not single IPs)", g.EffectiveTemplate(), g.Addresses())
	}
	if g := f.Groups[1]; len(g.Addresses()) != 1 || g.Addresses()[0] != "192.168.88.111" {
		t.Errorf("pc addresses = %v", g.Addresses())
	}
	if g := f.Groups[2]; g.EffectiveTemplate() != "basic" || g.HasCreds() {
		t.Errorf("a group without credentials is an unauthenticated basic scan, got %q", g.EffectiveTemplate())
	}
	if lvl, _ := f.Groups[0].CriticalityLevel(); lvl != 3 {
		t.Errorf("criticality high = %d, want 3", lvl)
	}
}

func TestInlineSecretsAreRefused(t *testing.T) {
	for _, key := range []string{"password", "Password", "passphrase", "token", "secret"} {
		doc := "version: 1\ngroups:\n  - name: a\n    targets: [10.0.0.1]\n    ssh: {user: u, " + key + ": hunter2}\n"
		_, err := Parse([]byte(doc))
		if err == nil || !strings.Contains(err.Error(), "environment variable") {
			t.Errorf("%s: want a refusal that points at *_env, got %v", key, err)
		}
		if err != nil && strings.Contains(err.Error(), "hunter2") {
			t.Errorf("the refusal must not echo the secret: %v", err)
		}
	}
}

func TestValidationErrors(t *testing.T) {
	cases := map[string]string{
		"wrong version":    "version: 2\ngroups:\n  - {name: a, targets: [10.0.0.1]}\n",
		"no groups":        "version: 1\ngroups: []\n",
		"bad name":         "version: 1\ngroups:\n  - {name: 'a b', targets: [10.0.0.1]}\n",
		"duplicate":        "version: 1\ngroups:\n  - {name: a, targets: [10.0.0.1]}\n  - {name: a, targets: [10.0.0.2]}\n",
		"no targets":       "version: 1\ngroups:\n  - {name: a}\n",
		"option as target": "version: 1\ngroups:\n  - {name: a, targets: ['-sS']}\n",
		"bad criticality":  "version: 1\ngroups:\n  - {name: a, targets: [10.0.0.1], criticality: urgent}\n",
		"ssh no secret":    "version: 1\ngroups:\n  - {name: a, targets: [10.0.0.1], ssh: {user: u}}\n",
		"winrm no user":    "version: 1\ngroups:\n  - {name: a, targets: [10.0.0.1], winrm: {password_env: X}}\n",
		"creds on basic":   "version: 1\ngroups:\n  - {name: a, targets: [10.0.0.1], template: basic, ssh: {user: u, password_env: X}}\n",
		"unknown field":    "version: 1\ngroups:\n  - {name: a, targets: [10.0.0.1], sudo_everything: true}\n",
		"unknown template": "version: 1\ngroups:\n  - {name: a, targets: [10.0.0.1], template: nessus}\n",
	}
	for name, doc := range cases {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestMissingEnv(t *testing.T) {
	f, _ := Parse([]byte(good))
	env := map[string]string{"LINUX_PW": "x"}
	look := func(k string) string { return env[k] }
	if got := f.Groups[0].MissingEnv(look); len(got) != 0 {
		t.Errorf("linux group: %v", got)
	}
	if got := f.Groups[1].MissingEnv(look); len(got) != 1 || got[0] != "WIN_PW" {
		t.Errorf("windows group: %v", got)
	}
}
