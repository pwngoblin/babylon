package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"babylon/internal/app"
	"babylon/internal/report"
	"babylon/internal/store"
)

func newScansCmd() *cobra.Command {
	var home string
	cmd := &cobra.Command{Use: "scans", Short: "Browse, export, compare and delete stored scans"}
	cmd.PersistentFlags().StringVar(&home, "home", defaultHome(), "data directory")

	open := func() (*app.App, error) { return app.Open(home) }

	cmd.AddCommand(&cobra.Command{
		Use: "list", Short: "List stored scans, newest first",
		RunE: func(c *cobra.Command, _ []string) error {
			a, err := open()
			if err != nil {
				return err
			}
			defer a.Close()
			list, err := a.St.ListScans(c.Context())
			if err != nil {
				return err
			}
			if len(list) == 0 {
				fmt.Fprintln(c.OutOrStdout(), "No scans stored yet. Run: babylon scan <targets>")
				return nil
			}
			w := c.OutOrStdout()
			fmt.Fprintf(w, "%-4s %-10s %-13s %-20s %-5s %-4s  %s\n", "ID", "STATUS", "TEMPLATE", "STARTED", "HOSTS", "JOBS", "FINDINGS (crit/high/med/low/info)")
			for _, s := range list {
				fmt.Fprintf(w, "%-4d %-10s %-13s %-20s %-5d %d/%-2d  %d/%d/%d/%d/%d  %s\n", s.ID, s.Status, s.Template, trimTS(s.StartedAt), s.Hosts,
					s.JobsDone, s.JobsTotal, s.Findings["critical"], s.Findings["high"], s.Findings["medium"], s.Findings["low"], s.Findings["info"], label(s))
			}
			return nil
		},
	})

	cmd.AddCommand(&cobra.Command{
		Use: "show <id>", Short: "Show a stored scan's results", Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			id, err := parseID(args[0])
			if err != nil {
				return err
			}
			a, err := open()
			if err != nil {
				return err
			}
			defer a.Close()
			sum, err := a.St.GetScanSummary(c.Context(), id)
			if err != nil {
				return err
			}
			fmt.Fprintf(c.OutOrStdout(), "Scan %d (%s), status %s\n", id, sum.Template, sum.Status)
			printSummary(c.OutOrStdout(), c.Context(), a.St, id, summaryFromStore(c.Context(), a.St, id), 0, a.Accuracy(c.Context(), id))
			return nil
		},
	})

	var format, outFile, accuracy, comp, encEnv string
	exp := &cobra.Command{
		Use: "export <id>", Short: "Export a scan report (json, md, csv, html)", Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			id, err := parseID(args[0])
			if err != nil {
				return err
			}
			a, err := open()
			if err != nil {
				return err
			}
			defer a.Close()
			acc := accuracy
			if acc == "" {
				acc = a.Accuracy(c.Context(), id)
			}
			r, err := report.Build(c.Context(), a.St, id, acc)
			if err != nil {
				return err
			}
			if comp != "" {
				if err := report.AttachCompliance(c.Context(), a.St, r, comp, filepath.Join(a.Home, "checks")); err != nil {
					return err
				}
			}
			if format == "pdf" {
				if outFile == "" {
					return fmt.Errorf("--format pdf needs -o <file.pdf>")
				}
				return report.RenderPDF(c.Context(), r, outFile)
			}
			var w io.Writer = c.OutOrStdout()
			var encBuf bytes.Buffer
			if encEnv != "" {
				if outFile == "" || format == "pdf" {
					return fmt.Errorf("--encrypt-env needs -o <file> and a text format (not pdf)")
				}
				if os.Getenv(encEnv) == "" {
					return fmt.Errorf("environment variable %s is empty or unset", encEnv)
				}
				w = &encBuf
			} else if outFile != "" {
				f, err := os.OpenFile(outFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // reports contain sensitive data
				if err != nil {
					return err
				}
				defer f.Close()
				w = f
			}
			var werr error
			switch format {
			case "json":
				werr = report.WriteJSON(w, r)
			case "md", "markdown":
				werr = report.WriteMarkdown(w, r)
			case "csv":
				werr = report.WriteCSV(w, r)
			case "html":
				werr = report.WriteHTML(w, r)
			case "nessus":
				werr = report.WriteNessus(w, r)
			case "sarif":
				werr = report.WriteSARIF(w, r)
			default:
				return fmt.Errorf("unknown format %q (json, md, csv, html, pdf, nessus, sarif)", format)
			}
			if werr != nil || encEnv == "" {
				return werr
			}
			blob, err := report.Encrypt(encBuf.Bytes(), os.Getenv(encEnv))
			if err != nil {
				return err
			}
			return os.WriteFile(outFile, blob, 0o600)
		},
	}
	exp.Flags().StringVar(&format, "format", "md", "json, md, csv, html, nessus (.nessus v2), sarif (2.1.0) or pdf (pdf needs Chrome/Chromium/weasyprint)")
	exp.Flags().StringVarP(&outFile, "output", "o", "", "write to a file (mode 0600) instead of stdout")
	exp.Flags().StringVar(&accuracy, "accuracy", "", "override the scan's report accuracy (normal or avoid-false-alarms)")
	exp.Flags().StringVar(&encEnv, "encrypt-env", "", "encrypt the report with the passphrase (at least 12 characters) in this environment variable; needs -o (decrypt with `scans decrypt`)")
	exp.Flags().StringVar(&comp, "compliance", "", "add a per-control section: nist-800-53, pci-dss-4 or iso-27001")
	cmd.AddCommand(exp)
	cmd.AddCommand(newScansImportCmd())

	var exFinding int64
	var exHost, exAcc string
	var exJSON bool
	ex := &cobra.Command{
		Use:   "explain <id>",
		Short: "Explain a finding (how found, how sure, why) or a host (what was checked and why checks did not run)",
		Long: `With --finding <finding id> (the id shown in reports and 'scans show'), explains how Babylon found it, why it
has its confidence, the raw evidence and what would settle any doubt. With --host <address>, lists what ran on
that host and groups the checks that did not run by reason, separating "not applicable" from "could not be
assessed". With neither, explains every live host.`,
		Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			id, err := parseID(args[0])
			if err != nil {
				return err
			}
			a, err := open()
			if err != nil {
				return err
			}
			defer a.Close()
			acc := exAcc
			if acc == "" {
				acc = a.Accuracy(c.Context(), id)
			}
			out := c.OutOrStdout()
			if exFinding != 0 {
				e, err := report.ExplainFinding(c.Context(), a.St, id, exFinding, acc)
				if err != nil {
					return err
				}
				if exJSON {
					return json.NewEncoder(out).Encode(e)
				}
				report.WriteExplainFinding(out, e)
				return nil
			}
			hosts := []string{exHost}
			if exHost == "" {
				r, err := report.Build(c.Context(), a.St, id, acc)
				if err != nil {
					return err
				}
				hosts = nil
				for _, h := range r.Hosts {
					hosts = append(hosts, h.Address)
				}
			}
			var all []*report.HostExplanation
			for _, h := range hosts {
				e, err := report.ExplainHost(c.Context(), a.St, id, h, acc)
				if err != nil {
					return err
				}
				all = append(all, e)
			}
			if exJSON {
				return json.NewEncoder(out).Encode(all)
			}
			for i, e := range all {
				if i > 0 {
					fmt.Fprintln(out)
				}
				report.WriteExplainHost(out, e)
			}
			return nil
		},
	}
	ex.Flags().Int64Var(&exFinding, "finding", 0, "finding id to explain")
	ex.Flags().StringVar(&exHost, "host", "", "host address to explain")
	ex.Flags().StringVar(&exAcc, "accuracy", "", "override the scan's report accuracy")
	ex.Flags().BoolVar(&exJSON, "json", false, "print JSON")
	cmd.AddCommand(ex)

	var decEnv, decOut string
	dec := &cobra.Command{
		Use: "decrypt <file>", Short: "Decrypt a report made with `scans export --encrypt-env`", Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			pass := os.Getenv(decEnv)
			if decEnv == "" || pass == "" {
				return fmt.Errorf("give --passphrase-env <VAR> naming a set environment variable")
			}
			blob, err := os.ReadFile(args[0])
			if err != nil {
				return err
			}
			plain, err := report.Decrypt(blob, pass)
			if err != nil {
				return err
			}
			if decOut == "" {
				_, err = c.OutOrStdout().Write(plain)
				return err
			}
			return os.WriteFile(decOut, plain, 0o600)
		},
	}
	dec.Flags().StringVar(&decEnv, "passphrase-env", "", "environment variable holding the passphrase")
	dec.Flags().StringVarP(&decOut, "output", "o", "", "write to a file (mode 0600) instead of stdout")
	cmd.AddCommand(dec)

	var diffMatch string
	diffCmd := &cobra.Command{
		Use: "diff <older-id> <newer-id>", Short: "Compare findings between two scans", Args: cobra.ExactArgs(2),
		Long: `Compares the findings of two scans. By default a finding is the same finding when Babylon's own identity matches.
When either scan was imported from another tool (template "imported"), identities differ for the same vulnerability, so
the comparison is made by host, port, protocol and CVE set instead; --match cve forces that, --match identity the default.`,
		RunE: func(c *cobra.Command, args []string) error {
			x, err := parseID(args[0])
			if err != nil {
				return err
			}
			y, err := parseID(args[1])
			if err != nil {
				return err
			}
			a, err := open()
			if err != nil {
				return err
			}
			defer a.Close()
			byCVE := diffMatch == "cve"
			if diffMatch == "" {
				for _, id := range []int64{x, y} {
					if sm, err := a.St.GetScanSummary(c.Context(), id); err == nil && sm.Template == "imported" {
						byCVE = true
					}
				}
			} else if diffMatch != "cve" && diffMatch != "identity" {
				return fmt.Errorf("--match must be identity or cve")
			}
			var d store.ScanDiff
			if byCVE {
				d, err = a.St.DiffScansByCVE(c.Context(), x, y)
			} else {
				d, err = a.St.DiffScans(c.Context(), x, y)
			}
			if err != nil {
				return err
			}
			w := c.OutOrStdout()
			fmt.Fprintf(w, "Comparing scan %d -> %d\n", x, y)
			if byCVE {
				fmt.Fprintln(w, "(matched by host, port, protocol and CVE set: coarser than Babylon's own finding identity)")
			}
			show := func(title string, list []store.FindingRow) {
				fmt.Fprintf(w, "\n%s (%d)\n", title, len(list))
				for _, f := range list {
					fmt.Fprintf(w, "  %-8s %-22s %s\n", strings.ToUpper(f.Severity), fmt.Sprintf("%s:%d", f.Address, f.Port), f.Title)
				}
			}
			show("NEW", d.New)
			show("NOT SEEN THIS TIME (resolved if the same hosts and engines were covered)", d.Resolved)
			fmt.Fprintf(w, "\nPersisting: %d\n", len(d.Persisting))
			return nil
		},
	}
	diffCmd.Flags().StringVar(&diffMatch, "match", "", "identity (Babylon's finding identity) or cve (host, port, protocol, CVE set); default: cve when a scan was imported, else identity")
	cmd.AddCommand(diffCmd)

	var yes bool
	del := &cobra.Command{
		Use: "delete <id>", Short: "Delete a scan and its raw output", Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			id, err := parseID(args[0])
			if err != nil {
				return err
			}
			if !yes {
				return fmt.Errorf("deleting scan %d is permanent; re-run with --yes to confirm", id)
			}
			a, err := open()
			if err != nil {
				return err
			}
			defer a.Close()
			if err := a.RemoveScanData(c.Context(), id); err != nil {
				return err
			}
			fmt.Fprintf(c.OutOrStdout(), "Deleted scan %d\n", id)
			return nil
		},
	}
	del.Flags().BoolVar(&yes, "yes", false, "confirm deletion")
	cmd.AddCommand(del)
	return cmd
}

func parseID(s string) (int64, error) {
	id, err := strconv.ParseInt(s, 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("invalid scan id %q", s)
	}
	return id, nil
}

func trimTS(s string) string {
	if len(s) >= 19 {
		return strings.Replace(s[:19], "T", " ", 1)
	}
	return s
}

func label(s store.ScanSummary) string {
	t := strings.Join(s.Targets, ",")
	if len(t) > 30 {
		t = t[:27] + "..."
	}
	if s.Name != "" {
		return s.Name + " [" + t + "]"
	}
	return t
}

// summaryFromStore rebuilds an orchestrator-style summary for display.
func summaryFromStore(ctx context.Context, st *store.Store, id int64) (sum orchestratorSummary) {
	sum.Counts, _ = st.JobCounts(ctx, id)
	s, err := st.GetScanSummary(ctx, id)
	if err == nil {
		sum.Status = s.Status
	}
	keys := make([]string, 0, len(sum.Counts))
	for k := range sum.Counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return sum
}
