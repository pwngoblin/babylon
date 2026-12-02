package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"babylon/internal/feeds"
	"babylon/internal/report"
	"babylon/internal/runner"
	"babylon/internal/store"
)

type toolCheck struct {
	name     string
	args     []string
	required bool
	why      string
	verRe    *regexp.Regexp // optional: tool-specific version pattern (first capture group)
}

var tools = []toolCheck{
	{name: "nmap", args: []string{"--version"}, required: true, why: "discovery, service fingerprinting, TLS"},
	{name: "nuclei", args: []string{"-version"}, required: true, why: "web/CVE/exposure templates", verRe: regexp.MustCompile(`Engine Version: v?(\d+\.\d+(?:\.\d+)?)`)},
	{name: "trivy", args: []string{"--version"}, why: "container images and language lockfiles (optional)"},
}

var versionRe = regexp.MustCompile(`\d+\.\d+(\.\d+)?`)

func newDoctorCmd() *cobra.Command {
	var home string
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check that required external tools and privileges are available",
		RunE: func(cmd *cobra.Command, _ []string) error {
			failed := false
			for _, t := range tools {
				status, ok := probe(cmd.Context(), t)
				mark := "ok  "
				if !ok {
					if t.required {
						mark = "FAIL"
						failed = true
					} else {
						mark = "warn"
					}
				}
				fmt.Fprintf(cmd.OutOrStdout(), "[%s] %-7s %s (%s)\n", mark, t.name, status, t.why)
			}
			if rd := report.FindPDFRenderer(); rd != nil {
				fmt.Fprintf(cmd.OutOrStdout(), "[ok  ] pdf     %s (PDF report export)\n", rd.Name)
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "[warn] pdf     no Chrome/Chromium/weasyprint found (PDF export unavailable; HTML still works)\n")
			}
			if _, err := exec.LookPath("nuclei"); err == nil {
				detail, ok, ran := nucleiSelfTest(cmd.Context(), feeds.NucleiDir(home), 20*time.Second)
				mark := "ok  "
				switch {
				case !ran:
					mark = "info"
				case !ok:
					mark = "FAIL"
					failed = true
				}
				fmt.Fprintf(cmd.OutOrStdout(), "[%s] nuclei  self-test: %s\n", mark, detail)
				if w := nucleiBuildWarning(cmd.Context()); w != "" {
					fmt.Fprintf(cmd.OutOrStdout(), "[warn] nuclei  build: %s\n", w)
				}
			}
			fmt.Fprintf(cmd.OutOrStdout(), "[info] nvd     api key: %s\n", nvdKeyStatus(home))
			doctorData(cmd.Context(), cmd.OutOrStdout(), home)
			fmt.Fprintf(cmd.OutOrStdout(), "[info] privileges: %s\n", privilegeNote())
			if failed {
				return fmt.Errorf("doctor found problems (see FAIL lines above)")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", defaultHome(), "data directory (Nuclei self-test templates and data-health check)")
	return cmd
}

func probe(ctx context.Context, t toolCheck) (string, bool) {
	if _, err := exec.LookPath(t.name); err != nil {
		return "not found in PATH", false
	}
	res, err := runner.Run(ctx, runner.Spec{Tool: t.name, Args: t.args, Timeout: 10 * time.Second, MaxStdout: 1 << 16})
	out := ""
	if res != nil {
		out = string(res.Stdout) + res.StderrTail
	}
	if err != nil && out == "" {
		return fmt.Sprintf("failed to run: %v", err), false
	}
	if t.verRe != nil {
		if m := t.verRe.FindStringSubmatch(out); m != nil {
			return "v" + m[1], true
		}
	}
	if v := versionRe.FindString(out); v != "" {
		return "v" + v, true
	}
	return strings.TrimSpace(firstLine(out)), true
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func privilegeNote() string {
	if os.Geteuid() == 0 {
		return "running as root: nmap SYN/ARP/UDP scans available"
	}
	return "unprivileged: nmap will use sudo if configured, otherwise fall back to connect scans (reduced discovery)"
}

// doctorData prints the data-health lines. Warnings never make doctor fail: stale data is a risk to report,
// not a broken installation. The database is only read, and not created when absent.
func doctorData(ctx context.Context, out io.Writer, home string) {
	for _, w := range homePermWarnings(home) {
		fmt.Fprintf(out, "[warn] perms   %s\n", w)
	}
	path := filepath.Join(home, "babylon.db")
	if _, err := os.Stat(path); err != nil {
		fmt.Fprintf(out, "[warn] data    no database at %s (run babylon update-feeds)\n", path)
		return
	}
	db, err := store.Open(path)
	if err != nil {
		fmt.Fprintf(out, "[warn] data    cannot open the database: %v\n", err)
		return
	}
	defer db.Close()
	hs, err := feeds.CheckHealth(ctx, store.New(db), time.Now())
	if err != nil {
		fmt.Fprintf(out, "[warn] data    health check failed: %v\n", err)
		return
	}
	for _, h := range hs {
		mark := map[string]string{"ok": "ok  ", "warn": "warn", "info": "info"}[h.Level]
		fmt.Fprintf(out, "[%s] data    %s\n", mark, h.Message)
	}
}

// homePermWarnings reports a data directory other users can enter, or secret-bearing files they can read. The
// database and reports are written owner-only by Babylon, but a directory created earlier (or by another tool)
// may be more open. Nothing is changed: that is the owner's decision.
func homePermWarnings(home string) []string {
	if runtime.GOOS == "windows" {
		return nil
	}
	var w []string
	if fi, err := os.Stat(home); err == nil && fi.Mode().Perm()&0o077 != 0 {
		w = append(w, fmt.Sprintf("%s is accessible to other users (mode %04o); run: chmod 700 %s", home, fi.Mode().Perm(), home))
	}
	for _, name := range []string{"babylon.db", "notify.yaml", "known_hosts", "feed-update.json"} {
		if fi, err := os.Stat(filepath.Join(home, name)); err == nil && fi.Mode().Perm()&0o077 != 0 {
			w = append(w, fmt.Sprintf("%s is readable by other users (mode %04o); run: chmod 600 %s", name, fi.Mode().Perm(), filepath.Join(home, name)))
		}
	}
	return w
}
