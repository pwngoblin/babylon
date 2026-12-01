package audit

import (
	"strings"
	"testing"
	"time"
)

// Everything a host prints is untrusted text. None of the collectors' parsers may panic, whatever a host sends.
func FuzzHostOutputParsers(f *testing.F) {
	for _, s := range []string{
		"ID=ubuntu\nVERSION_ID=\"22.04\"\n",
		"bash\t5.1-6\tinstall ok installed\tamd64\tbash\t5.1-6\n",
		"openssl\t1:3.0.7-1.el9\tx86_64\topenssl-3.0.7-1.el9.src.rpm\n",
		"musl-1.2.3-r4 x86_64 {musl} (MIT) [installed]\n",
		"permitrootlogin yes\nciphers a,b,c\nport 22\n",
		"tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\n",
		"640 root shadow /etc/shadow\n",
		"net.ipv4.ip_forward = 1\nkernel.kptr_restrict = 2\n",
		"/nginx|nginx:1|false|host|host|root|/var/run/docker.sock:/s,|[SYS_ADMIN]\n",
		"PASS_MAX_DAYS 90\nminlen = 8\n",
		"root:x:0:0:root:/root:/bin/bash\n::\n:::::\n",
		"/dev/sda1 / ext4 rw,relatime 0 0\n",
		"ssh.service enabled\n",
		"\"AutoUpdate\" = 1;\n{ a = (1, 2); }",
		"Minimum password length: 7\n",
		"brew 1.2\nopenssl@3 3.1.0 3.0.9\n",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		ParseOSRelease(s)
		ParseDpkg(s)
		ParseRPM(s)
		ParseAPK(s)
		ParseSSHD(s, true)
		ParseSSHD(s, false)
		ParseSS(s)
		ParseStat(s)
		ParseSysctl(s)
		ParseDocker(s)
		ParseKeyValues(s)
		ParsePasswd(s)
		ParseMounts(s)
		ParseUnits(s)
		ParseDefaults(s)
		parseBrew(s)
		parseNetAccounts(s)
		ParseSIP(s)
		ParseGatekeeper(s)
		ParseFileVault(s)
		ParseALF(s)
		ParseStealth(s)
	})
}

// A rule file can come from anyone with write access to ~/.babylon/audits: it must never crash a scan.
func FuzzParseDecl(f *testing.F) {
	f.Add([]byte("schema: 1\nrules:\n  - id: A-B-001\n    title: t\n    severity: low\n    synopsis: s\n    remediation: r\n    kind: config\n    source: sysctl\n    key: k\n    op: eq\n    value: \"1\"\n    tests:\n      - {name: a, expect: pass, facts: {sysctl: {k: \"1\"}}}\n      - {name: b, expect: fail, facts: {sysctl: {k: \"0\"}}}\n"))
	f.Add([]byte("schema: 1\nrules: [{}]\n"))
	f.Add([]byte("&a [*a]"))
	f.Fuzz(func(t *testing.T, b []byte) { ParseDecl(b, "fuzz") })
}

// A hostile host can return megabytes of one shape of text. Parsing must stay roughly linear.
func TestHostOutputParsersAreNotQuadratic(t *testing.T) {
	shapes := map[string]string{
		"newlines": strings.Repeat("\n", 1<<20),
		"tabs":     strings.Repeat("a\t", 1<<19),
		"one line": strings.Repeat("x", 1<<20),
		"pairs":    strings.Repeat("key value\n", 1<<17),
		"colons":   strings.Repeat(":", 1<<20),
		"quotes":   strings.Repeat("\"'", 1<<19),
		"braces":   strings.Repeat("{(", 1<<19),
	}
	start := time.Now()
	for name, s := range shapes {
		t0 := time.Now()
		ParseDpkg(s)
		ParseRPM(s)
		ParseAPK(s)
		ParseSSHD(s, true)
		ParseSS(s)
		ParseStat(s)
		ParseSysctl(s)
		ParseDocker(s)
		ParseKeyValues(s)
		ParsePasswd(s)
		ParseMounts(s)
		ParseUnits(s)
		ParseDefaults(s)
		parseBrew(s)
		parseNetAccounts(s)
		if d := time.Since(t0); d > 5*time.Second {
			t.Errorf("%s: %v for 1 MB", name, d)
		}
	}
	t.Logf("all shapes in %v", time.Since(start))
}
