package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"babylon/internal/app"
	"babylon/internal/nessusimport"
)

func newScansImportCmd() *cobra.Command {
	var home, name string
	cmd := &cobra.Command{
		Use:   "import <file.nessus>",
		Short: "Import a .nessus (v2) export as a read-only scan, to browse and diff next to native scans",
		Long: `Reads a Nessus v2 export and stores it as a completed scan with template "imported". Babylon did not produce
or verify these findings: they are marked as imported (engine nessus-import) and are never matched against feeds or
audited again. Evidence text is redacted and truncated like native evidence. The file is treated as untrusted input.`,
		Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			f, err := os.Open(args[0])
			if err != nil {
				return err
			}
			defer f.Close()
			a, err := app.Open(home)
			if err != nil {
				return err
			}
			defer a.Close()
			res, err := nessusimport.Import(c.Context(), a.St, f, name)
			if err != nil {
				return err
			}
			fmt.Fprintf(c.OutOrStdout(), "imported %d hosts, %d findings as scan %d (babylon scans show %d)\n", res.Hosts, res.Findings, res.ScanID, res.ScanID)
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", defaultHome(), "data directory")
	cmd.Flags().StringVar(&name, "name", "", "scan name (default: the report name in the file)")
	return cmd
}
