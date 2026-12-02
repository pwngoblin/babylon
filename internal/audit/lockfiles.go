package audit

import (
	"bufio"
	"context"
	"encoding/json"
	"path"
	"regexp"
	"sort"
	"strings"

	"babylon/internal/store"
)

// cmdLockfiles reads dependency lockfiles under a short list of application directories. It is one fixed command with no
// argument taken from scan data, read-only, and it never runs an interpreter or project code (unlike `pip list` or
// `npm ls`, which can execute hooks). The path is passed to the inner shell as a positional argument, never interpolated.
// -xdev keeps it off network mounts, -maxdepth 5 and -size -2M bound the work, and the runner caps the output.
// Only dependency names and versions are ever kept from what it prints (see ParseLockfiles).
const cmdLockfiles = `find /srv /opt /var/www /usr/local -maxdepth 5 -xdev -type f \( -name package-lock.json -o -name requirements.txt -o -name go.sum -o -name poetry.lock \) -size -2M -exec sh -c 'printf "\n@@FILE %s\n" "$1"; cat "$1"' _ {} \; 2>/dev/null`

func init() { allow(cmdLockfiles) }

// Dep is one dependency named by a lockfile.
type Dep struct {
	Ecosystem string // OSV ecosystem: npm, PyPI or Go
	Name      string
	Version   string
	Source    string // the lockfile path
}

const maxDeps = 20000

// ParseLockfiles splits the output of cmdLockfiles at its "@@FILE <path>" markers and extracts (ecosystem, name, version)
// from each known lockfile. Anything else in the files (registry URLs, integrity hashes, tokens an index URL might carry)
// is discarded here and never stored. Duplicates are removed; the count is capped.
func ParseLockfiles(out string) []Dep {
	var deps []Dep
	seen := map[Dep]bool{}
	add := func(d Dep) {
		k := Dep{Ecosystem: d.Ecosystem, Name: d.Name, Version: d.Version}
		if d.Name == "" || d.Version == "" || seen[k] || len(deps) >= maxDeps {
			return
		}
		seen[k] = true
		deps = append(deps, d)
	}
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	var file string
	var body strings.Builder
	flush := func() {
		if file == "" {
			return
		}
		text := body.String()
		switch path.Base(file) {
		case "package-lock.json":
			for _, d := range parseNPMLock(text) {
				d.Source = file
				add(d)
			}
		case "requirements.txt":
			for _, d := range parseRequirements(text) {
				d.Source = file
				add(d)
			}
		case "go.sum":
			for _, d := range parseGoSum(text) {
				d.Source = file
				add(d)
			}
		case "poetry.lock":
			for _, d := range parsePoetryLock(text) {
				d.Source = file
				add(d)
			}
		}
		body.Reset()
	}
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "@@FILE ") {
			flush()
			file = strings.TrimSpace(strings.TrimPrefix(line, "@@FILE "))
			continue
		}
		if file != "" && body.Len() < 4<<20 {
			body.WriteString(line)
			body.WriteByte('\n')
		}
	}
	flush()
	return deps
}

func parseNPMLock(text string) []Dep {
	var doc struct {
		Packages map[string]struct {
			Version string `json:"version"`
		} `json:"packages"`
		Dependencies map[string]npmDep `json:"dependencies"`
	}
	if json.Unmarshal([]byte(text), &doc) != nil {
		return nil
	}
	var out []Dep
	for key, p := range doc.Packages { // lockfile v2/v3: "node_modules/a/node_modules/b"
		if key == "" {
			continue
		}
		i := strings.LastIndex(key, "node_modules/")
		if i < 0 {
			continue // a workspace link, not a published package
		}
		out = append(out, Dep{Ecosystem: "npm", Name: key[i+len("node_modules/"):], Version: p.Version})
	}
	var walk func(m map[string]npmDep)
	walk = func(m map[string]npmDep) { // lockfile v1: nested "dependencies"
		for name, d := range m {
			out = append(out, Dep{Ecosystem: "npm", Name: name, Version: d.Version})
			walk(d.Dependencies)
		}
	}
	walk(doc.Dependencies)
	sort.Slice(out, func(i, j int) bool { return out[i].Name+out[i].Version < out[j].Name+out[j].Version })
	return out
}

type npmDep struct {
	Version      string            `json:"version"`
	Dependencies map[string]npmDep `json:"dependencies"`
}

var reqPin = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([0-9][^\s;#\\]*)`)

// pyName is PyPI's normalised project name, which is how OSV names PyPI packages.
func pyName(n string) string {
	return strings.ToLower(regexp.MustCompile(`[-_.]+`).ReplaceAllString(n, "-"))
}

// parseRequirements keeps exact pins ("name==1.2.3") only: a range or an unpinned name does not say what is installed.
func parseRequirements(text string) []Dep {
	var out []Dep
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "-") || strings.Contains(l, "://") {
			continue
		}
		if m := reqPin.FindStringSubmatch(l); m != nil {
			out = append(out, Dep{Ecosystem: "PyPI", Name: pyName(m[1]), Version: m[2]})
		}
	}
	return out
}

func parseGoSum(text string) []Dep {
	var out []Dep
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) < 3 || strings.HasSuffix(f[1], "/go.mod") || !strings.HasPrefix(f[1], "v") {
			continue // the "/go.mod" lines only hash the module file; the plain line is the used version
		}
		out = append(out, Dep{Ecosystem: "Go", Name: f[0], Version: f[1]})
	}
	return out
}

var tomlStr = regexp.MustCompile(`^(name|version)\s*=\s*"([^"]*)"\s*$`)

func parsePoetryLock(text string) []Dep {
	var out []Dep
	var name, ver string
	inPkg := false // only the top-level keys of a [[package]] table are the package itself
	emit := func() {
		if name != "" && ver != "" {
			out = append(out, Dep{Ecosystem: "PyPI", Name: pyName(name), Version: ver})
		}
		name, ver = "", ""
	}
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case l == "[[package]]":
			emit()
			inPkg = true
		case strings.HasPrefix(l, "["): // [package.dependencies], [metadata]...: keys below are not the package
			emit()
			inPkg = false
		case inPkg:
			if m := tomlStr.FindStringSubmatch(l); m != nil {
				if m[1] == "name" && name == "" {
					name = m[2]
				} else if m[1] == "version" && ver == "" {
					ver = m[2]
				}
			}
		}
	}
	emit()
	return out
}

// DepVuln is one dependency affected by one advisory.
type DepVuln struct {
	Dep      Dep
	Advisory string
	CVE      string
	Fixed    string
	Summary  string
}

func depScheme(eco string) string {
	if eco == "PyPI" {
		return "pep440"
	}
	return "semver" // npm and Go modules (OSV uses SemVer ranges for both)
}

// MatchDeps finds dependencies whose pinned version lies in an OSV advisory range for their ecosystem. Advisories that
// give only an explicit version list (no range) are not matched, and the OSV ecosystems must have been downloaded
// (update-feeds --only osv); with none, nothing is reported and the caller records that data was missing.
func MatchDeps(ctx context.Context, src AdvisorySource, deps []Dep) ([]DepVuln, error) {
	byEco := map[string][]Dep{}
	for _, d := range deps {
		byEco[d.Ecosystem] = append(byEco[d.Ecosystem], d)
	}
	var out []DepVuln
	for eco, ds := range byEco {
		names := make([]string, 0, len(ds))
		seen := map[string]bool{}
		for _, d := range ds {
			if !seen[d.Name] {
				seen[d.Name] = true
				names = append(names, d.Name)
			}
		}
		advs, err := src.OSVForPackages(ctx, eco, names)
		if err != nil {
			return nil, err
		}
		byName := map[string][]store.PkgAdvisory{}
		for _, a := range advs {
			byName[a.Package] = append(byName[a.Package], a)
		}
		scheme := depScheme(eco)
		for _, d := range ds {
			for _, a := range byName[d.Name] {
				if !affected(scheme, d.Version, a) {
					continue
				}
				cves := a.CVEs
				if len(cves) == 0 {
					cves = []string{""}
				}
				for _, cve := range cves {
					out = append(out, DepVuln{Dep: d, Advisory: a.Advisory, CVE: cve, Fixed: a.Fixed, Summary: a.Summary})
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Dep.Ecosystem != b.Dep.Ecosystem {
			return a.Dep.Ecosystem < b.Dep.Ecosystem
		}
		if a.Dep.Name != b.Dep.Name {
			return a.Dep.Name < b.Dep.Name
		}
		return a.Advisory+a.CVE < b.Advisory+b.CVE
	})
	return out, nil
}
