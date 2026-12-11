package audit

import (
	"bytes"
	"embed"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"babylon/internal/pkgver"

	"gopkg.in/yaml.v3"
)

// Declarative local audit rules (plan G3): the data-only layer of the credentialed audit, a
// counterpart to Nessus .audit files. A rule is evaluated purely against facts the audit already
// collected, so it cannot cause a command to run on a host: the Go command allowlist stays the only
// place that decides what is executed. Everything is validated at load time and a malformed rule
// fails the scan instead of being skipped.

const DeclSchema = 1

// Sources a config rule can read, each backed by a fact the collector already gathers.
var declSources = map[string]bool{"sshd": true, "sysctl": true, "login_defs": true, "pwquality": true, "unit": true, "mount": true, "pam": true}

var declOps = map[string]bool{
	"eq": true, "ne": true, "in": true, "not_in": true, "le": true, "ge": true, "lt": true, "gt": true,
	"present": true, "absent": true, "contains": true, "not_contains": true,
}

var declSeverities = map[string]bool{"info": true, "low": true, "medium": true, "high": true, "critical": true}

var declIDRe = regexp.MustCompile(`^[A-Z][A-Z0-9]*(-[A-Z0-9]+)+$`)

// DeclFile is one YAML file of rules.
type DeclFile struct {
	Schema int        `yaml:"schema"`
	Rules  []DeclRule `yaml:"rules"`
}

// DeclRule describes the compliant state; a host that does not meet it fails.
type DeclRule struct {
	ID          string   `yaml:"id"`
	Title       string   `yaml:"title"`
	Severity    string   `yaml:"severity"`
	Synopsis    string   `yaml:"synopsis"`
	Remediation string   `yaml:"remediation"`
	Controls    []string `yaml:"controls"`
	OS          []string `yaml:"os"`   // optional: only hosts whose os-release ID is listed
	Kind        string   `yaml:"kind"` // config | package

	// config
	Source string   `yaml:"source"`
	Key    string   `yaml:"key"`
	Op     string   `yaml:"op"`
	Value  string   `yaml:"value"`
	Values []string `yaml:"values"`

	// package
	Package    string `yaml:"package"`    // installed (binary) package name
	Introduced string `yaml:"introduced"` // optional lower bound (affected from)
	Fixed      string `yaml:"fixed"`      // installed < fixed fails
	Forbidden  bool   `yaml:"forbidden"`  // the package must not be installed at all
	Scheme     string `yaml:"scheme"`     // deb | rpm | apk, only for hosts whose OS is not recognised

	Tests []DeclTest `yaml:"tests"`

	source string
}

// DeclTest is a fixture: facts and the verdict the rule must give.
type DeclTest struct {
	Name   string      `yaml:"name"`
	Expect string      `yaml:"expect"` // pass | fail | unknown
	Facts  DeclFixture `yaml:"facts"`
}

type DeclFixture struct {
	OS        string              `yaml:"os"`
	OSVersion string              `yaml:"os_version"`
	SSHD      map[string][]string `yaml:"sshd"`
	SSHDSrc   string              `yaml:"sshd_source"` // "sshd -T" (default) or "sshd_config"
	Sysctl    map[string]string   `yaml:"sysctl"`
	LoginDefs map[string]string   `yaml:"login_defs"`
	PwQuality map[string]string   `yaml:"pwquality"`
	Units     []string            `yaml:"units"`  // systemd units enabled at boot ([] = systemd, nothing enabled)
	Mounts    map[string]string   `yaml:"mounts"` // mount point -> options
	PAM       map[string]string   `yaml:"pam"`    // PAM module -> its arguments
	Packages  []DeclPkg           `yaml:"packages"`
}

type DeclPkg struct {
	Name    string `yaml:"name"`
	Version string `yaml:"version"`
}

func (f DeclFixture) facts() *Facts {
	out := &Facts{OS: OSInfo{ID: f.OS, VersionID: f.OSVersion}, Sysctl: f.Sysctl}
	if f.SSHD != nil {
		out.SSHD = f.SSHD
		out.SSHDSrc = "sshd -T"
		if f.SSHDSrc != "" {
			out.SSHDSrc = f.SSHDSrc
		}
	}
	if f.LoginDefs != nil || f.PwQuality != nil || f.Units != nil || f.Mounts != nil || f.PAM != nil {
		out.Baseline = &Baseline{LoginDefs: f.LoginDefs, PwQuality: f.PwQuality, PAM: f.PAM}
		if f.Units != nil {
			out.Baseline.Units = map[string]bool{}
			for _, u := range f.Units {
				out.Baseline.Units[u] = true
			}
		}
		for p, o := range f.Mounts {
			out.Baseline.Mounts = append(out.Baseline.Mounts, Mount{Path: p, Type: "tmpfs", Options: o})
		}
	}
	for _, p := range f.Packages {
		out.Packages = append(out.Packages, Package{Name: p.Name, Version: p.Version, SrcName: p.Name, SrcVersion: p.Version})
	}
	return out
}

// ParseDecl parses and validates one file; the rule fixtures are run, so a rule that does not do what
// its own tests say is rejected.
func ParseDecl(data []byte, source string) ([]DeclRule, error) {
	var f DeclFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	if f.Schema != DeclSchema {
		return nil, fmt.Errorf("%s: schema must be %d", source, DeclSchema)
	}
	if len(f.Rules) == 0 {
		return nil, fmt.Errorf("%s: no rules", source)
	}
	seen := map[string]bool{}
	for i := range f.Rules {
		r := &f.Rules[i]
		r.source = source
		if err := r.validate(); err != nil {
			return nil, fmt.Errorf("%s: rule %q: %w", source, r.ID, err)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("%s: duplicate rule id %s", source, r.ID)
		}
		seen[r.ID] = true
		if err := r.RunFixtures(); err != nil {
			return nil, fmt.Errorf("%s: rule %s: %w", source, r.ID, err)
		}
	}
	return f.Rules, nil
}

func (r *DeclRule) validate() error {
	if !declIDRe.MatchString(r.ID) {
		return fmt.Errorf("id must look like ORG-AREA-001")
	}
	for _, b := range append(append([]Rule(nil), Rules...), MacRules...) {
		if b.ID == r.ID {
			return fmt.Errorf("id clashes with a built-in rule")
		}
	}
	for _, b := range WinRules {
		if b.ID == r.ID {
			return fmt.Errorf("id clashes with a built-in rule")
		}
	}
	if strings.TrimSpace(r.Title) == "" || strings.TrimSpace(r.Synopsis) == "" || strings.TrimSpace(r.Remediation) == "" {
		return fmt.Errorf("title, synopsis and remediation are required")
	}
	if !declSeverities[r.Severity] {
		return fmt.Errorf("severity must be info, low, medium, high or critical")
	}
	switch r.Kind {
	case "config":
		if !declSources[r.Source] {
			return fmt.Errorf("source must be one of sshd, sysctl, login_defs, pwquality")
		}
		if strings.TrimSpace(r.Key) == "" {
			return fmt.Errorf("key is required")
		}
		if !declOps[r.Op] {
			return fmt.Errorf("unknown op %q", r.Op)
		}
		switch r.Op {
		case "present", "absent":
			if r.Value != "" || len(r.Values) > 0 {
				return fmt.Errorf("op %s takes no value", r.Op)
			}
		case "in", "not_in":
			if len(r.Values) == 0 || r.Value != "" {
				return fmt.Errorf("op %s needs values (a list) and no value", r.Op)
			}
		case "le", "ge", "lt", "gt":
			if _, err := strconv.ParseFloat(r.Value, 64); err != nil || len(r.Values) > 0 {
				return fmt.Errorf("op %s needs a numeric value", r.Op)
			}
		default:
			if r.Value == "" || len(r.Values) > 0 {
				return fmt.Errorf("op %s needs a value", r.Op)
			}
		}
		if r.Package != "" || r.Fixed != "" || r.Introduced != "" || r.Forbidden {
			return fmt.Errorf("package fields are not allowed on a config rule")
		}
	case "package":
		if strings.TrimSpace(r.Package) == "" {
			return fmt.Errorf("package is required")
		}
		if r.Forbidden == (r.Fixed != "") {
			return fmt.Errorf("give exactly one of fixed or forbidden")
		}
		if r.Forbidden && r.Introduced != "" {
			return fmt.Errorf("introduced only applies with fixed")
		}
		if r.Scheme != "" && r.Scheme != "deb" && r.Scheme != "rpm" && r.Scheme != "apk" {
			return fmt.Errorf("scheme must be deb, rpm or apk")
		}
		if r.Source != "" || r.Key != "" || r.Op != "" || r.Value != "" || len(r.Values) > 0 {
			return fmt.Errorf("config fields are not allowed on a package rule")
		}
	default:
		return fmt.Errorf("kind must be config or package")
	}
	for _, c := range r.Controls {
		if !strings.Contains(c, ":") {
			return fmt.Errorf("control %q must be written FRAMEWORK:ID, e.g. NIST-800-53:AC-17", c)
		}
	}
	pass, fail := 0, 0
	for _, t := range r.Tests {
		switch t.Expect {
		case "pass":
			pass++
		case "fail":
			fail++
		case "unknown":
		default:
			return fmt.Errorf("test %q: expect must be pass, fail or unknown", t.Name)
		}
	}
	if pass == 0 || fail == 0 {
		return fmt.Errorf("needs at least one test expecting pass and one expecting fail")
	}
	return nil
}

// RunFixtures evaluates every test against the rule.
func (r *DeclRule) RunFixtures() error {
	for _, t := range r.Tests {
		res := r.Eval(t.Facts.facts())
		if string(res.Status) != t.Expect {
			return fmt.Errorf("test %q: got %s, want %s (%s%s)", t.Name, res.Status, t.Expect, res.Evidence, res.Reason)
		}
	}
	return nil
}

// Applies reports whether the rule is meant for this host.
func (r *DeclRule) Applies(f *Facts) bool {
	if len(r.OS) == 0 {
		return true
	}
	for _, o := range r.OS {
		if strings.EqualFold(o, f.OS.ID) {
			return true
		}
	}
	return false
}

// Rule adapts the declarative rule to the engine's Rule type.
func (r DeclRule) Rule() Rule {
	rr := r
	return Rule{ID: r.ID, Title: r.Title, Severity: r.Severity, Synopsis: r.Synopsis, Eval: rr.Eval}
}

// Eval is the whole interpreter: no I/O, only the facts it is given.
func (r *DeclRule) Eval(f *Facts) Result {
	var res Result
	if r.Kind == "package" {
		res = r.evalPackage(f)
	} else {
		res = r.evalConfig(f)
	}
	if res.Status == Fail {
		res.Remediation = r.Remediation
	}
	return res
}

func unknown(why string) Result { return Result{Status: Unknown, Reason: why} }

func (r *DeclRule) evalPackage(f *Facts) Result {
	var found []Package
	for _, p := range f.Packages {
		if p.Name == r.Package {
			found = append(found, p)
		}
	}
	if len(f.Packages) == 0 {
		return unknown("the installed package list was not collected")
	}
	if len(found) == 0 {
		return Result{Status: Pass, Evidence: r.Package + " is not installed"}
	}
	if r.Forbidden {
		return Result{Status: Fail, Evidence: fmt.Sprintf("%s %s is installed but must not be", found[0].Name, found[0].Version)}
	}
	scheme := r.Scheme
	if _, s := f.OS.Ecosystem(); s != "" {
		scheme = s
	}
	if scheme == "" {
		return unknown("the version ordering for this operating system is unknown (set scheme: deb, rpm or apk)")
	}
	for _, p := range found {
		below, ok := pkgver.Compare(scheme, p.Version, r.Fixed)
		if !ok {
			return unknown("unsupported version scheme " + scheme)
		}
		if below >= 0 {
			continue
		}
		if r.Introduced != "" {
			if c, _ := pkgver.Compare(scheme, p.Version, r.Introduced); c < 0 {
				continue
			}
		}
		return Result{Status: Fail, Evidence: fmt.Sprintf("%s %s is older than the fixed version %s", p.Name, p.Version, r.Fixed)}
	}
	return Result{Status: Pass, Evidence: fmt.Sprintf("%s %s is at or above %s", found[0].Name, found[0].Version, r.Fixed)}
}

// lookup returns the value of the key from the rule's source. ok=false with a reason means unknown;
// ok=true with present=false means the source was read and the key is genuinely not set.
func (r *DeclRule) lookup(f *Facts) (val string, present bool, why string) {
	key := r.Key
	switch r.Source {
	case "sshd":
		if f.SSHD == nil {
			return "", false, "sshd configuration was not readable (needs a privileged account, or --ssh-sudo)"
		}
		v, ok := f.SSHD[strings.ToLower(key)]
		if !ok {
			if f.SSHDSrc != "sshd -T" {
				return "", false, "key not set in sshd_config and the effective configuration (sshd -T) was not readable, so the default is unknown"
			}
			return "", false, ""
		}
		return strings.Join(v, " "), true, ""
	case "sysctl":
		if f.Sysctl == nil {
			return "", false, "sysctl values were not collected"
		}
		v, ok := f.Sysctl[key]
		if !ok {
			return "", false, "sysctl key " + key + " is not among the values the audit collects"
		}
		return v, true, ""
	case "login_defs", "pwquality":
		var m map[string]string
		if f.Baseline != nil {
			m = f.Baseline.LoginDefs
			if r.Source == "pwquality" {
				m = f.Baseline.PwQuality
			}
		}
		if m == nil {
			return "", false, r.Source + " was not readable on this host"
		}
		v, ok := m[key]
		return v, ok, ""
	case "unit":
		// The value is "enabled" or "disabled": a unit that is not installed is not enabled.
		if f.Baseline == nil || f.Baseline.Units == nil {
			return "", false, "the systemd unit list was not readable (the host may not use systemd)"
		}
		if f.Baseline.Units[key] {
			return "enabled", true, ""
		}
		return "disabled", true, ""
	case "mount":
		if f.Baseline == nil || len(f.Baseline.Mounts) == 0 {
			return "", false, "/proc/mounts was not readable"
		}
		for i := len(f.Baseline.Mounts) - 1; i >= 0; i-- { // the last mount on a path is the visible one
			if m := f.Baseline.Mounts[i]; m.Path == key {
				return m.Options, true, ""
			}
		}
		return "", false, key + " is not a separate mount, so its options cannot be set"
	case "pam":
		if f.Baseline == nil || f.Baseline.PAM == nil {
			return "", false, "the PAM configuration (common-auth/password, system-auth, password-auth) was not readable"
		}
		v, ok := f.Baseline.PAM[key]
		return v, ok, ""
	}
	return "", false, "unknown source"
}

func (r *DeclRule) evalConfig(f *Facts) Result {
	val, present, why := r.lookup(f)
	if why != "" {
		return unknown(why)
	}
	label := r.Source + " " + r.Key
	if !present {
		switch r.Op {
		case "absent":
			return Result{Status: Pass, Evidence: label + " is not set"}
		case "present":
			return Result{Status: Fail, Evidence: label + " is not set"}
		}
		return unknown(label + " is not set and its default is not known to Babylon")
	}
	switch r.Op {
	case "present":
		return Result{Status: Pass, Evidence: fmt.Sprintf("%s = %s", label, val)}
	case "absent":
		return Result{Status: Fail, Evidence: fmt.Sprintf("%s = %s", label, val)}
	}
	ev := fmt.Sprintf("%s = %s", label, val)
	var ok bool
	switch r.Op {
	case "eq":
		ok = strings.EqualFold(val, r.Value)
	case "ne":
		ok = !strings.EqualFold(val, r.Value)
	case "in", "not_in":
		hit := false
		for _, w := range r.Values {
			hit = hit || strings.EqualFold(val, w)
		}
		ok = hit == (r.Op == "in")
	case "contains", "not_contains":
		hit := false
		for _, tok := range strings.FieldsFunc(val, func(c rune) bool { return c == ',' || c == ' ' || c == '\t' }) {
			hit = hit || strings.EqualFold(tok, r.Value)
		}
		ok = hit == (r.Op == "contains")
	default: // numeric
		a, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
		if err != nil {
			return unknown(fmt.Sprintf("%s has the non-numeric value %q", label, val))
		}
		b, _ := strconv.ParseFloat(r.Value, 64)
		switch r.Op {
		case "le":
			ok = a <= b
		case "ge":
			ok = a >= b
		case "lt":
			ok = a < b
		case "gt":
			ok = a > b
		}
	}
	if ok {
		return Result{Status: Pass, Evidence: ev}
	}
	return Result{Status: Fail, Evidence: ev}
}

//go:embed builtin/*.yaml
var builtinDecl embed.FS

// BuiltinDecl returns the built-in declarative rules shipped with Babylon (builtin/*.yaml), parsed and fixture-tested.
func BuiltinDecl() ([]DeclRule, error) {
	entries, err := builtinDecl.ReadDir("builtin")
	if err != nil {
		return nil, err
	}
	var out []DeclRule
	for _, e := range entries {
		data, err := builtinDecl.ReadFile("builtin/" + e.Name())
		if err != nil {
			return nil, err
		}
		rules, err := ParseDecl(data, "built-in "+e.Name())
		if err != nil {
			return nil, err
		}
		out = append(out, rules...)
	}
	return out, nil
}

// LoadDeclDir returns the built-in rules followed by every *.yaml/*.yml file in dir. A missing directory is fine; a malformed file is an
// error, so a typo can never silently remove a check. Ids are unique across files.
func LoadDeclDir(dir string) ([]DeclRule, error) {
	out, err := BuiltinDecl()
	if err != nil {
		return nil, err
	}
	seen := map[string]string{}
	for _, r := range out {
		seen[r.ID] = "the built-in rules"
	}
	if dir == "" {
		return out, nil
	}
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if e.IsDir() || (ext != ".yaml" && ext != ".yml") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		rules, err := ParseDecl(data, path)
		if err != nil {
			return nil, err
		}
		for _, r := range rules {
			if prev, dup := seen[r.ID]; dup {
				return nil, fmt.Errorf("rule id %s appears in %s and %s", r.ID, prev, path)
			}
			seen[r.ID] = path
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// DeclControls maps rule ids to their declared controls, for the compliance report.
func DeclControls(rules []DeclRule) map[string][]string {
	m := map[string][]string{}
	for _, r := range rules {
		if len(r.Controls) > 0 {
			m[r.ID] = r.Controls
		}
	}
	return m
}
