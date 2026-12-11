// Package fleet reads an inventory file: named groups of hosts, each with the credential references and settings
// its scan needs. The file never holds a secret. Passwords and passphrases are named by environment variable
// (password_env), exactly like the --ssh-password-env flags, so the file can live in git and be shared.
package fleet

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"babylon/internal/policy"
)

// File is the parsed inventory.
type File struct {
	Version int     `yaml:"version"`
	Groups  []Group `yaml:"groups"`
}

// Group is a set of hosts scanned together with one set of credentials per protocol.
type Group struct {
	Name        string   `yaml:"name"`
	Targets     []string `yaml:"targets"`
	Template    string   `yaml:"template"` // default: credentialed when any credential is given, else basic
	Timing      string   `yaml:"timing"`
	AssumeUp    bool     `yaml:"assume_up"`
	Criticality string   `yaml:"criticality"` // low, medium, high, critical (literal IP targets only)
	Fragile     bool     `yaml:"fragile"`     // literal IP targets only: no active probes
	SSH         *SSH     `yaml:"ssh"`
	WinRM       *WinRM   `yaml:"winrm"`
	DB          *DB      `yaml:"db"`
}

// SSH is a Linux/macOS credential reference.
type SSH struct {
	User          string `yaml:"user"`
	PasswordEnv   string `yaml:"password_env"`
	Key           string `yaml:"key"`
	PassphraseEnv string `yaml:"passphrase_env"`
	Port          int    `yaml:"port"`
	Sudo          bool   `yaml:"sudo"`
	TrustNewHosts bool   `yaml:"trust_new_hosts"`
}

// WinRM is a Windows credential reference.
type WinRM struct {
	User        string `yaml:"user"`
	PasswordEnv string `yaml:"password_env"`
	Port        int    `yaml:"port"`
	HTTP        bool   `yaml:"http"`
	InsecureTLS bool   `yaml:"insecure_tls"`
}

// DB is a PostgreSQL/MySQL/MariaDB/MongoDB/SQL Server/Oracle credential reference.
type DB struct {
	User           string `yaml:"user"`
	PasswordEnv    string `yaml:"password_env"`
	Name           string `yaml:"name"`
	AllowPlaintext bool   `yaml:"allow_plaintext"`
}

var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// secretKeys are field names that would put a secret in the file. They are refused with a pointer to the *_env form
// instead of the generic "unknown field" message.
var secretKeys = map[string]bool{"password": true, "passphrase": true, "secret": true, "token": true, "pass": true, "pw": true}

// Load reads and validates an inventory file.
func Load(path string) (*File, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse validates an inventory document.
func Parse(b []byte) (*File, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(b, &root); err != nil {
		return nil, fmt.Errorf("inventory: %w", err)
	}
	if err := rejectSecrets(&root); err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var f File
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("inventory: %w", err)
	}
	if err := f.Validate(); err != nil {
		return nil, err
	}
	return &f, nil
}

func rejectSecrets(n *yaml.Node) error {
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			if k := strings.ToLower(n.Content[i].Value); secretKeys[k] {
				return fmt.Errorf("inventory line %d: %q would store a secret in the file; name an environment variable instead (for example password_env: MY_HOST_PW)", n.Content[i].Line, n.Content[i].Value)
			}
		}
	}
	for _, c := range n.Content {
		if err := rejectSecrets(c); err != nil {
			return err
		}
	}
	return nil
}

// Validate checks structure and values without touching the network or the environment.
func (f *File) Validate() error {
	if f.Version != 1 {
		return fmt.Errorf("inventory: version must be 1 (got %d)", f.Version)
	}
	if len(f.Groups) == 0 {
		return fmt.Errorf("inventory: no groups")
	}
	seen := map[string]bool{}
	for i := range f.Groups {
		g := &f.Groups[i]
		if !nameRE.MatchString(g.Name) {
			return fmt.Errorf("inventory: group %d: name %q must be 1-64 letters, digits, '.', '_' or '-'", i+1, g.Name)
		}
		if seen[g.Name] {
			return fmt.Errorf("inventory: duplicate group name %q", g.Name)
		}
		seen[g.Name] = true
		if len(g.Targets) == 0 {
			return fmt.Errorf("inventory: group %q has no targets", g.Name)
		}
		if _, err := policy.ParseTargets(g.Targets); err != nil {
			return fmt.Errorf("inventory: group %q: %w", g.Name, err)
		}
		if _, err := g.CriticalityLevel(); err != nil {
			return fmt.Errorf("inventory: group %q: %w", g.Name, err)
		}
		if err := g.validateCreds(); err != nil {
			return fmt.Errorf("inventory: group %q: %w", g.Name, err)
		}
		if g.Template != "" {
			if _, err := policy.Resolve(g.Template, policy.Flags{Timing: g.Timing}); err != nil {
				return fmt.Errorf("inventory: group %q: %w", g.Name, err)
			}
			if g.HasCreds() && g.Template != policy.TemplateCredentialed {
				return fmt.Errorf("inventory: group %q has credentials, so its template must be %q", g.Name, policy.TemplateCredentialed)
			}
		}
	}
	return nil
}

func (g *Group) validateCreds() error {
	if s := g.SSH; s != nil {
		if s.User == "" {
			return fmt.Errorf("ssh: user is required")
		}
		if s.PasswordEnv == "" && s.Key == "" {
			return fmt.Errorf("ssh: give password_env or key")
		}
	}
	if w := g.WinRM; w != nil {
		if w.User == "" || w.PasswordEnv == "" {
			return fmt.Errorf("winrm: user and password_env are required")
		}
	}
	if d := g.DB; d != nil {
		if d.User == "" || d.PasswordEnv == "" {
			return fmt.Errorf("db: user and password_env are required")
		}
	}
	return nil
}

// HasCreds reports whether the group asks for any credentialed audit.
func (g *Group) HasCreds() bool { return g.SSH != nil || g.WinRM != nil || g.DB != nil }

// EffectiveTemplate is the template the group runs with.
func (g *Group) EffectiveTemplate() string {
	if g.Template != "" {
		return g.Template
	}
	if g.HasCreds() {
		return policy.TemplateCredentialed
	}
	return policy.TemplateBasic
}

// CriticalityLevel maps the name to the store's 1-4 scale; 0 means "not set".
func (g *Group) CriticalityLevel() (int, error) {
	switch strings.ToLower(g.Criticality) {
	case "":
		return 0, nil
	case "low":
		return 1, nil
	case "medium":
		return 2, nil
	case "high":
		return 3, nil
	case "critical":
		return 4, nil
	}
	return 0, fmt.Errorf("criticality %q must be low, medium, high or critical", g.Criticality)
}

// Addresses returns the targets that are single IP addresses: the only ones an asset attribute can be attached to
// before the scan, since a range or hostname has no fixed asset identity yet.
func (g *Group) Addresses() []string {
	var out []string
	for _, t := range g.Targets {
		if a, err := netip.ParseAddr(strings.TrimSpace(t)); err == nil {
			out = append(out, a.String())
		}
	}
	return out
}

// EnvRefs lists every environment variable the group names.
func (g *Group) EnvRefs() []string {
	var out []string
	add := func(s string) {
		if s != "" {
			out = append(out, s)
		}
	}
	if g.SSH != nil {
		add(g.SSH.PasswordEnv)
		add(g.SSH.PassphraseEnv)
	}
	if g.WinRM != nil {
		add(g.WinRM.PasswordEnv)
	}
	if g.DB != nil {
		add(g.DB.PasswordEnv)
	}
	return out
}

// MissingEnv returns the referenced environment variables that are unset or empty, using lookup (os.Getenv when nil).
func (g *Group) MissingEnv(lookup func(string) string) []string {
	if lookup == nil {
		lookup = os.Getenv
	}
	var out []string
	for _, e := range g.EnvRefs() {
		if lookup(e) == "" {
			out = append(out, e)
		}
	}
	return out
}
