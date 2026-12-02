package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"babylon/internal/dbmaint"
)

func newDBCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "db", Short: "Database maintenance"}
	var home string
	var skipSpace bool
	compact := &cobra.Command{
		Use:   "compact",
		Short: "Shrink the database file by returning unused space to the disk (VACUUM)",
		Long: `Deleted feed rows and columns Babylon no longer fills leave free pages inside the database file; they are
reused but never returned to the disk. compact rebuilds the file. It needs about the database's size in free disk
space (checked first), blocks other users of the database while it runs, and refuses to run during a scan or a feed
update. Take a backup first if the data matters: babylon backup <archive>.`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			free := dbmaint.FreeBytes
			if skipSpace {
				free = nil
			}
			res, err := dbmaint.Compact(c.Context(), home, free)
			if err != nil {
				return err
			}
			fmt.Fprintf(c.OutOrStdout(), "database %.2f GB -> %.2f GB (%.2f GB returned)\n",
				float64(res.Before)/1e9, float64(res.After)/1e9, float64(res.Before-res.After)/1e9)
			return nil
		},
	}
	compact.Flags().StringVar(&home, "home", defaultHome(), "data directory")
	compact.Flags().BoolVar(&skipSpace, "skip-space-check", false, "do not check free disk space first")
	cmd.AddCommand(compact)
	return cmd
}
