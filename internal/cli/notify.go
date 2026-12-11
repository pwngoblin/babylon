package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"babylon/internal/notify"
)

func newNotifyCmd() *cobra.Command {
	var home string
	cmd := &cobra.Command{
		Use:   "notify",
		Short: "Webhook, email and GitHub-issue notifications for new findings (configure ~/.babylon/notify.yaml)",
	}
	cmd.PersistentFlags().StringVar(&home, "home", defaultHome(), "data directory")
	cmd.AddCommand(&cobra.Command{
		Use:   "test",
		Short: "Check notify.yaml and send a test message",
		RunE: func(c *cobra.Command, _ []string) error {
			cfg, err := notify.Load(home)
			if err != nil {
				return err
			}
			if cfg == nil {
				return fmt.Errorf("no notify.yaml in %s. Example:\n\nwebhook:\n  url: https://hooks.example.com/services/XXX\n  format: slack   # or json\nemail:            # optional; TLS is required\n  host: smtp.example.com\n  tls: starttls   # or implicit (port 465)\n  username: alerts@example.com\n  password_env: BABYLON_SMTP_PASSWORD   # the password itself is never in this file\n  from: alerts@example.com\n  to: [ops@example.com]\ngithub_issues:    # optional; one issue per finding (reopened if it comes back), private repositories only unless allow_public_repo: true\n  repo: acme/security-findings\n  token_env: BABYLON_GITHUB_TOKEN\n  close_resolved: false   # true: close the issue when a later scan no longer sees the finding (default: comment only)\nmin_severity: high\n\n(then chmod 600 the file)", home)
			}
			msg := &notify.Message{Text: "Babylon test notification: the webhook is configured correctly.", Targets: []string{"test"}}
			if err := cfg.Send(c.Context(), msg); err != nil {
				return err
			}
			fmt.Fprintln(c.OutOrStdout(), "test message sent")
			return nil
		},
	})
	return cmd
}
