package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"babylon/internal/app"
	"babylon/internal/fleet"
	"babylon/internal/policy"
	"babylon/internal/store"
)

func newFleetCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "fleet",
		Short: "Scan a mixed fleet (Linux, macOS, Windows, databases) from one inventory file",
		Long: `An inventory file lists groups of hosts and the credentials each group's audit needs.
The file never holds a secret: passwords and passphrases are named by environment variable (password_env).

  version: 1
  groups:
    - name: linux-servers
      targets: [10.0.0.0/28, web1.lab]
      ssh: {user: audit, password_env: LINUX_PW, sudo: true, trust_new_hosts: true}
      criticality: high
    - name: gaming-pc
      targets: [192.168.88.111]
      assume_up: true
      winrm: {user: scanner, password_env: WIN_PW, insecure_tls: true}

Each group runs as its own scan, so every scan keeps a single credential set and its own history.`,
	}
	cmd.AddCommand(newFleetCheckCmd(), newFleetScanCmd())
	return cmd
}

func newFleetCheckCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "check <inventory.yaml>",
		Short: "Validate an inventory and report which credential variables are missing (touches no host)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			f, err := fleet.Load(args[0])
			if err != nil {
				return err
			}
			return writeFleetCheck(cmd.OutOrStdout(), f)
		},
	}
}

func writeFleetCheck(w io.Writer, f *fleet.File) error {
	bad := 0
	for i := range f.Groups {
		g := &f.Groups[i]
		kinds := []string{}
		if g.SSH != nil {
			kinds = append(kinds, "ssh")
		}
		if g.WinRM != nil {
			kinds = append(kinds, "winrm")
		}
		if g.DB != nil {
			kinds = append(kinds, "db")
		}
		if len(kinds) == 0 {
			kinds = append(kinds, "no credentials (network scan only)")
		}
		fmt.Fprintf(w, "%-20s %-12s %d target(s)  %s\n", g.Name, g.EffectiveTemplate(), len(g.Targets), strings.Join(kinds, ", "))
		if miss := g.MissingEnv(nil); len(miss) > 0 {
			bad++
			fmt.Fprintf(w, "  MISSING environment variable(s): %s (this group would not be scanned)\n", strings.Join(miss, ", "))
		}
		if (g.Criticality != "" || g.Fragile) && len(g.Addresses()) < len(g.Targets) {
			fmt.Fprintf(w, "  note: criticality/fragile apply only to single IP targets; ranges and hostnames in this group are scanned without them\n")
		}
	}
	if bad > 0 {
		return fmt.Errorf("%d group(s) lack credentials in the environment", bad)
	}
	fmt.Fprintln(w, "inventory ok")
	return nil
}

func newFleetScanCmd() *cobra.Command {
	var home, only string
	var yes bool
	cmd := &cobra.Command{
		Use:   "scan <inventory.yaml>",
		Short: "Run one scan per group in the inventory",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			f, err := fleet.Load(args[0])
			if err != nil {
				return err
			}
			return runFleet(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), f, home, only, yes)
		},
	}
	cmd.Flags().StringVar(&home, "home", defaultHome(), "data directory (database and raw scan output)")
	cmd.Flags().StringVar(&only, "group", "", "scan only this group")
	cmd.Flags().BoolVar(&yes, "yes", false, "confirm that you are authorized to scan every target in the inventory")
	return cmd
}

// groupOptions turns one inventory group into the options of an ordinary single-credential scan.
func groupOptions(g *fleet.Group, home string) scanOptions {
	o := scanOptions{
		home: home, template: g.EffectiveTemplate(), name: "fleet: " + g.Name, timing: g.Timing, assumeUp: g.AssumeUp,
		workers: 2, nucleiWork: 2, accuracy: app.AccuracyNormal, sshPort: 22,
	}
	if o.timing == "" {
		o.timing = policy.TimingStandard
	}
	if s := g.SSH; s != nil {
		o.sshUser, o.sshKey, o.sshPassEnv, o.sshPassphraseEnv = s.User, expandHome(s.Key), s.PasswordEnv, s.PassphraseEnv
		o.sshSudo, o.trustNew = s.Sudo, s.TrustNewHosts
		if s.Port > 0 {
			o.sshPort = s.Port
		}
	}
	if w := g.WinRM; w != nil {
		o.winrmUser, o.winrmPassEnv, o.winrmPort, o.winrmHTTP, o.winrmInsecure = w.User, w.PasswordEnv, w.Port, w.HTTP, w.InsecureTLS
	}
	if d := g.DB; d != nil {
		o.dbUser, o.dbPassEnv, o.dbName, o.dbPlaintext = d.User, d.PasswordEnv, d.Name, d.AllowPlaintext
	}
	return o
}

func runFleet(ctx context.Context, out, errw io.Writer, f *fleet.File, home, only string, yes bool) error {
	if only != "" {
		found := false
		for i := range f.Groups {
			found = found || f.Groups[i].Name == only
		}
		if !found {
			return fmt.Errorf("no group named %q in the inventory", only)
		}
	}
	if !yes {
		return errors.New("a fleet scan touches every host in the inventory; check it with `babylon fleet check`, then repeat with --yes to confirm you are authorized to scan all of them")
	}
	type outcome struct {
		group, result string
	}
	var results []outcome
	failed := 0
	for i := range f.Groups {
		g := &f.Groups[i]
		if only != "" && g.Name != only {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		fmt.Fprintf(out, "\n=== group %s (%s) ===\n", g.Name, g.EffectiveTemplate())
		if miss := g.MissingEnv(nil); len(miss) > 0 {
			// Never fall back to an unauthenticated scan: it would look like a clean audit of a host that was not audited.
			msg := fmt.Sprintf("NOT SCANNED: environment variable(s) %s are unset", strings.Join(miss, ", "))
			fmt.Fprintln(errw, "group "+g.Name+": "+msg)
			results = append(results, outcome{g.Name, msg})
			failed++
			continue
		}
		if err := applyAssetSettings(ctx, home, g); err != nil {
			fmt.Fprintf(errw, "group %s: %v\n", g.Name, err)
			results = append(results, outcome{g.Name, "NOT SCANNED: " + err.Error()})
			failed++
			continue
		}
		if err := runScan(ctx, out, errw, groupOptions(g, home), g.Targets); err != nil {
			results = append(results, outcome{g.Name, "FAILED: " + err.Error()})
			failed++
			continue
		}
		results = append(results, outcome{g.Name, "scanned"})
	}
	fmt.Fprintln(out, "\nFleet summary")
	for _, r := range results {
		fmt.Fprintf(out, "  %-20s %s\n", r.group, r.result)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d group(s) did not complete; a group that was not scanned says nothing about its hosts", failed, len(results))
	}
	return nil
}

// applyAssetSettings records criticality and the fragile flag for the group's single-IP targets before the scan, so
// the scan already respects them (fragile hosts get no active probes) and the report ranks them.
func applyAssetSettings(ctx context.Context, home string, g *fleet.Group) error {
	lvl, err := g.CriticalityLevel()
	if err != nil {
		return err
	}
	addrs := g.Addresses()
	if (lvl == 0 && !g.Fragile) || len(addrs) == 0 {
		return nil
	}
	a, err := app.Open(home)
	if err != nil {
		return err
	}
	defer a.Close()
	for _, ad := range addrs {
		u := store.AssetUpdate{}
		if lvl != 0 {
			l := lvl
			u.Criticality = &l
		}
		if g.Fragile {
			t := true
			u.Fragile = &t
		}
		if err := a.St.UpdateAsset(ctx, ad, u); err != nil {
			return fmt.Errorf("asset %s: %w", ad, err)
		}
	}
	return nil
}

// expandHome resolves a leading "~/" the way a shell would, since a path in a file never goes through one.
func expandHome(p string) string {
	if strings.HasPrefix(p, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, p[2:])
		}
	}
	return p
}
