package audit

import (
	"context"
	"strings"
	"testing"

	"babylon/internal/store"
)

func depSet(ds []Dep) map[string]bool {
	m := map[string]bool{}
	for _, d := range ds {
		m[d.Ecosystem+"|"+d.Name+"|"+d.Version] = true
	}
	return m
}

func TestParseLockfilesFourFormatsAndRedaction(t *testing.T) {
	out := strings.Join([]string{
		"@@FILE /srv/app/package-lock.json",
		`{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.15","resolved":"https://user:SECRETTOKEN@registry.example/lodash.tgz","integrity":"sha512-abc"},"node_modules/a/node_modules/b":{"version":"1.0.0"},"packages/lib":{"link":true}}}`,
		"@@FILE /srv/legacy/package-lock.json",
		`{"lockfileVersion":1,"dependencies":{"express":{"version":"4.16.0","dependencies":{"qs":{"version":"6.5.1"}}}}}`,
		"@@FILE /opt/py/requirements.txt",
		"# comment",
		"Django==2.2.0  # pinned",
		"Requests[security]==2.19.0 ; python_version > '3'",
		"flask>=1.0",
		"-r other.txt",
		"-e git+https://token@github.com/x/y.git#egg=y",
		"https://example.com/pkg.whl",
		"Pillow_Lib===9.0.0 \\",
		"    --hash=sha256:deadbeef",
		"@@FILE /srv/go/go.sum",
		"golang.org/x/text v0.3.0 h1:abc=",
		"golang.org/x/text v0.3.0/go.mod h1:def=",
		"github.com/pkg/errors v0.9.1 h1:ghi=",
		"@@FILE /srv/py2/poetry.lock",
		"[[package]]",
		`name = "Jinja2"`,
		`version = "2.10"`,
		"[package.dependencies]",
		`name = "not-a-package"`,
		`version = "9.9.9"`,
		"[[package]]",
		`name = "urllib3"`,
		`version = "1.24"`,
		"@@FILE /srv/other/unknown.txt",
		"nothing==1.0",
	}, "\n")
	deps := ParseLockfiles(out)
	got := depSet(deps)
	for _, want := range []string{
		"npm|lodash|4.17.15", "npm|b|1.0.0", "npm|express|4.16.0", "npm|qs|6.5.1",
		"PyPI|django|2.2.0", "PyPI|requests|2.19.0", "PyPI|pillow-lib|9.0.0",
		"Go|golang.org/x/text|v0.3.0", "Go|github.com/pkg/errors|v0.9.1",
		"PyPI|jinja2|2.10", "PyPI|urllib3|1.24",
	} {
		if !got[want] {
			t.Errorf("missing %s; got %v", want, got)
		}
	}
	for _, bad := range []string{"PyPI|flask|1.0", "PyPI|nothing|1.0", "PyPI|not-a-package|9.9.9", "npm|app|", "npm|lib|"} {
		if got[bad] {
			t.Errorf("must not report %s", bad)
		}
	}
	for _, d := range deps { // only names, versions and the lockfile path survive: no URL, token, hash
		for _, s := range []string{d.Name, d.Version, d.Source} {
			if strings.Contains(s, "SECRETTOKEN") || strings.Contains(s, "sha512") || strings.Contains(s, "deadbeef") || strings.Contains(s, "://") {
				t.Errorf("secret-bearing text kept in %+v", d)
			}
		}
	}
}

func TestParseLockfilesToleratesGarbageAndIsBounded(t *testing.T) {
	if d := ParseLockfiles("@@FILE /srv/package-lock.json\n{not json"); len(d) != 0 {
		t.Errorf("broken JSON gave %v", d)
	}
	if d := ParseLockfiles(""); len(d) != 0 {
		t.Errorf("empty gave %v", d)
	}
	var b strings.Builder
	b.WriteString("@@FILE /srv/requirements.txt\n")
	for i := 0; i < maxDeps+500; i++ {
		b.WriteString("pkg" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + "==" + strings.Repeat("1.", i%5) + "0\n")
	}
	if n := len(ParseLockfiles(b.String())); n > maxDeps {
		t.Errorf("%d deps exceed the cap of %d", n, maxDeps)
	}
}

func TestLockfileCommandIsFixedReadOnlyAndAllowlisted(t *testing.T) {
	found := false
	for _, c := range AllowedCommands() {
		if c == cmdLockfiles {
			found = true
		}
	}
	if !found {
		t.Fatal("the lockfile command must be in the allowlist")
	}
	for _, bad := range []string{"rm ", "mv ", "chmod", "chown", "dd ", "mkfs", "> /", ">>", "pip ", "npm ", "python", "node ", "go run", "curl", "wget", "-delete", "-ok "} {
		if strings.Contains(cmdLockfiles, bad) {
			t.Errorf("lockfile command contains %q", bad)
		}
	}
	// find is only safe with its actions pinned: the one -exec allowed is the fixed echo-and-cat, and no action that
	// writes, deletes or runs something else may appear.
	pinned := strings.Replace(cmdLockfiles, `-exec sh -c 'printf "\n@@FILE %s\n" "$1"; cat "$1"' _ {} \;`, "", 1)
	if pinned == cmdLockfiles {
		t.Error("the only -exec must be the fixed echo-and-cat")
	}
	for _, bad := range []string{"-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fls", "-fprintf", "-printf", "-prune", "-delete"} {
		if strings.Contains(pinned, bad) {
			t.Errorf("after removing the fixed action, find still has %q", bad)
		}
	}
	if !strings.HasPrefix(cmdLockfiles, "find /srv /opt /var/www /usr/local ") {
		t.Error("the search roots are fixed")
	}
	if strings.Contains(cmdLockfiles, "/home") || strings.Contains(cmdLockfiles, "/root") {
		t.Error("the agreed scope excludes /home and /root")
	}
	if !strings.Contains(cmdLockfiles, "-xdev") || !strings.Contains(cmdLockfiles, "-size -2M") || !strings.Contains(cmdLockfiles, "-maxdepth") {
		t.Error("the command must be bounded (-xdev, -size, -maxdepth)")
	}
}

func TestMatchDepsUsesTheEcosystemsOwnVersionRules(t *testing.T) {
	db, _ := store.Open(":memory:")
	st := store.New(db)
	defer st.Close()
	rec := func(eco, id, cve, pkg, intro, fixed string) store.OSVRecord {
		return store.OSVRecord{ID: id, Aliases: []string{cve}, Summary: "bug in " + pkg,
			Affected: []store.OSVAffected{{Ecosystem: eco, Package: pkg, Introduced: intro, Fixed: fixed}}}
	}
	for eco, recs := range map[string][]store.OSVRecord{
		"PyPI": {rec("PyPI", "PYSEC-1", "CVE-2022-1", "django", "2.2", "2.2.28"), rec("PyPI", "PYSEC-2", "CVE-2022-2", "django", "3.0", "3.0.14")},
		"npm":  {rec("npm", "GHSA-1", "CVE-2021-3", "lodash", "0", "4.17.21")},
		"Go":   {rec("Go", "GO-1", "CVE-2022-4", "golang.org/x/text", "0", "0.3.8")},
	} {
		if err := st.ReplaceOSVEcosystem(context.Background(), eco, recs, store.FeedInfo{Name: "osv:" + eco}); err != nil {
			t.Fatal(err)
		}
	}
	deps := []Dep{
		{Ecosystem: "PyPI", Name: "django", Version: "2.2.0", Source: "/srv/a/requirements.txt"},  // in [2.2, 2.2.28)
		{Ecosystem: "PyPI", Name: "django", Version: "2.2.28", Source: "/srv/a/requirements.txt"}, // the fix itself
		{Ecosystem: "PyPI", Name: "django", Version: "4.0", Source: "/srv/a/requirements.txt"},    // above both ranges
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.15", Source: "/srv/b/package-lock.json"},
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.21", Source: "/srv/b/package-lock.json"},
		{Ecosystem: "Go", Name: "golang.org/x/text", Version: "v0.3.0", Source: "/srv/c/go.sum"}, // "v" prefix vs advisory 0.3.8
	}
	vulns, err := MatchDeps(context.Background(), st, deps)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, v := range vulns {
		got[v.Dep.Name+" "+v.Dep.Version] = v.CVE
	}
	want := map[string]string{"django 2.2.0": "CVE-2022-1", "lodash 4.17.15": "CVE-2021-3", "golang.org/x/text v0.3.0": "CVE-2022-4"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q, want %q (all: %v)", k, got[k], v, got)
		}
	}
}

// A lockfile that does not end in a newline must not swallow the next file's marker (found on a real lab host).
func TestMarkerAfterAFileWithoutTrailingNewlineIsStillSeen(t *testing.T) {
	out := "\n@@FILE /srv/web/package-lock.json\n" + `{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.15"}}}` +
		"\n@@FILE /srv/app/requirements.txt\nDjango==2.2.0\n"
	got := depSet(ParseLockfiles(out))
	if !got["npm|lodash|4.17.15"] || !got["PyPI|django|2.2.0"] {
		t.Fatalf("got %v", got)
	}
}
