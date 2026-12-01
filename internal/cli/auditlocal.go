package cli

import (
	"fmt"
	"path/filepath"

	"github.com/spf13/cobra"

	"babylon/internal/app"
	"babylon/internal/audit"
	"babylon/internal/scan"
)

func newAuditLocalCmd() *cobra.Command {
	var home string
	cmd := &cobra.Command{
		Use:   "audit-local",
		Short: "Audit this machine (macOS or Linux) without SSH: patch level, packages and hardening settings",
		Long: `Runs the credentialed audit on the machine Babylon is running on. It collects facts with the same fixed
read-only commands as an SSH audit (nothing else can run, and there is no sudo), matches packages or macOS releases
against the downloaded feeds, evaluates the hardening rules and stores the result as a scan you can show, export,
triage and diff. Use it to check a Mac or Linux box without turning on Remote Login / sshd.

It cannot audit any other machine. Run 'babylon update-feeds --only apple' (macOS) or --only osv first.`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			a, err := app.Open(home)
			if err != nil {
				return err
			}
			defer a.Close()
			rules, err := audit.LoadDeclDir(filepath.Join(home, "audits"))
			if err != nil {
				return err
			}
			id, err := scan.AuditLocal(c.Context(), a.St, rules)
			if id != 0 {
				fmt.Fprintf(c.OutOrStdout(), "local audit stored as scan %d: babylon scans show %d\n", id, id)
			}
			return err
		},
	}
	cmd.Flags().StringVar(&home, "home", defaultHome(), "data directory")
	return cmd
}
