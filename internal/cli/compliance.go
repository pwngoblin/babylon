package cli

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"babylon/internal/compliance"
)

func newComplianceCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "compliance", Short: "What Babylon can assess for a compliance framework"}
	var home string
	var asJSON, listControls bool
	cov := &cobra.Command{
		Use:   "coverage <" + strings.Join(compliance.Frameworks(), "|") + ">",
		Short: "Which controls have at least one mapped check, and how thin the evidence is",
		Long: `Independent of any scan: counts the controls of a framework that at least one built-in check, check pack or
audit rule supports, and lists controls backed by only one check. It does not give a percentage of the framework (that
would need the full control catalogue) and it is not an assessment: the mapping is Babylon's own approximation.`,
		Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			reg, err := compliance.DefaultRegistry(filepath.Join(home, "checks"))
			if err != nil {
				return err
			}
			cv, err := compliance.CoverageFor(args[0], reg)
			if err != nil {
				return err
			}
			out := c.OutOrStdout()
			if asJSON {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(cv)
			}
			fmt.Fprintf(out, "%s\n  controls with at least one mapped check: %d\n  checks mapped to this framework: %d\n", cv.Title, len(cv.Controls), cv.ChecksMapped)
			if cv.Catalog > 0 {
				fmt.Fprintf(out, "  base controls in the framework: %d; with at least one check: %d (%.1f%%)\n", cv.Catalog, cv.CatalogCovered, 100*float64(cv.CatalogCovered)/float64(cv.Catalog))
			}
			fmt.Fprintf(out, "  controls backed by a single check: %d\n  checks that support only other frameworks: %d\n", len(cv.SingleCheck), len(cv.ChecksElsewhere))
			if listControls {
				fmt.Fprintln(out)
				for _, ct := range cv.Controls {
					fmt.Fprintf(out, "  %-8s %-3d %s\n", ct.ID, len(ct.Checks), ct.Title)
				}
			}
			fmt.Fprintf(out, "\n%s\n", cv.Caveat)
			return nil
		},
	}
	cov.Flags().StringVar(&home, "home", defaultHome(), "data directory (user check packs and audit rules are included)")
	cov.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	cov.Flags().BoolVar(&listControls, "controls", false, "list every control with its number of checks")
	cmd.AddCommand(cov)
	return cmd
}
