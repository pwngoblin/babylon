package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"babylon/internal/backup"
)

func newBackupCmd() *cobra.Command {
	var home string
	var raw bool
	cmd := &cobra.Command{
		Use:   "backup <archive.tar.gz>",
		Short: "Back up the database, host pins, scope, notify config, check packs and audit rules",
		Long: `Writes one gzip archive (mode 0600, never overwrites) with a consistent snapshot of the database
and your configuration. Nuclei templates are not included (update-feeds downloads them again); raw scan
output is included only with --raw. The database holds the downloaded vulnerability feeds and can be
several GB: allow time and disk space. The archive may contain a webhook secret: store it like a credential.`,
		Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			res, err := backup.Create(c.Context(), home, args[0], raw)
			if err != nil {
				return err
			}
			fmt.Fprintf(c.OutOrStdout(), "wrote %s (%d files, %.1f MB uncompressed)\n", args[0], res.Files, float64(res.Bytes)/1e6)
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", defaultHome(), "data directory")
	cmd.Flags().BoolVar(&raw, "raw", false, "also include raw scan output (<home>/scans)")
	return cmd
}

func newRestoreCmd() *cobra.Command {
	var home string
	cmd := &cobra.Command{
		Use:   "restore <archive.tar.gz>",
		Short: "Restore a backup into an empty data directory (refuses to overwrite an existing database)",
		Args:  cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			res, err := backup.Restore(args[0], home)
			if err != nil {
				return err
			}
			fmt.Fprintf(c.OutOrStdout(), "restored %d files into %s; database opened and passed its integrity check\n", res.Files, home)
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", defaultHome(), "data directory to restore into")
	return cmd
}
