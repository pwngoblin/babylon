// Package feeds downloads and indexes the vulnerability data Babylon matches against (NVD, OSV, KEV, EPSS,
// MSRC, Apple, exploit indexes, Nuclei templates). The CLI and the web UI both call Run, so they behave the same.
package feeds

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"babylon/internal/engines/nuclei"
	"babylon/internal/intel"
	"babylon/internal/runner"
	"babylon/internal/store"
)

// All lists every feed name accepted by Only.
var All = []string{"nuclei-templates", "kev", "epss", "nvd", "cvelist", "osv", "msrc", "exploitdb", "metasploit", "apple"}

// Options controls one update run.
type Options struct {
	Home         string
	Only         []string
	TemplatesDir string
	// TemplatesExpect pins the checkout: a digest (or prefix, at least 8 hex chars) printed by an earlier update. The
	// index is not replaced when the checkout on disk has a different digest. Use with NoDownload.
	TemplatesExpect string
	NoDownload      bool
	OSV             []string
	NVDPages        int
	CVEYear         int
	MSRCMonths      int
	AppleMonths     int
	Status          bool
}

// DefaultOptions returns the options `babylon update-feeds` uses when no flag is given.
func DefaultOptions(home string) Options {
	return Options{Home: home, OSV: intel.DefaultOSVEcosystems, CVEYear: 2024, MSRCMonths: 12, AppleMonths: 24}
}

// HeartbeatEvery is how often a still-running feed reports that it is alive. Large feeds spend minutes in one
// step (a database write has no natural progress points), and silence looks like a hang.
var HeartbeatEvery = 15 * time.Second

func heartbeat(out io.Writer, name string) (stop func()) {
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	start := time.Now()
	go func() {
		defer wg.Done()
		t := time.NewTicker(HeartbeatEvery)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				fmt.Fprintf(out, "  ... %s still working (%s elapsed; big feeds spend most of this time writing to the database)\n", name, time.Since(start).Round(time.Second))
			}
		}
	}()
	return func() { close(done); wg.Wait() }
}

// Run updates the requested feeds, writing progress lines to out. A nil st makes Run open (and close)
// the database under o.Home; a caller that already has the store open passes it in so there is one writer.
func Run(ctx context.Context, out io.Writer, o Options, st *store.Store) (runErr error) {
	want := map[string]bool{}
	for _, f := range o.Only {
		ok := false
		for _, a := range All {
			ok = ok || a == f
		}
		if !ok {
			return fmt.Errorf("unknown feed %q (available: %s)", f, strings.Join(All, ", "))
		}
		want[f] = true
	}
	if len(want) == 0 {
		for _, a := range All {
			want[a] = true
		}
	}
	if err := os.MkdirAll(o.Home, 0o700); err != nil {
		return err
	}
	if st == nil {
		db, err := store.Open(filepath.Join(o.Home, "babylon.db"))
		if err != nil {
			return err
		}
		st = store.New(db)
		defer st.Close()
	}

	if o.Status {
		return PrintStatus(ctx, out, st)
	}
	// Record progress where the web UI can see it, and refuse to overlap another live update.
	names := o.Only
	if len(names) == 0 {
		names = All
	}
	tr, err := beginTracking(o.Home, out, names)
	if err != nil {
		return err
	}
	out = tr
	defer func() { tr.finish(runErr) }()

	var failures []error
	run := func(name string, fn func() error) {
		if !want[name] {
			return
		}
		start := time.Now()
		stop := heartbeat(out, name)
		err := fn()
		stop()
		checkpoint(st) // keep the write-ahead log small: a log left behind by a killed run made one feed take 24 minutes instead of 18 seconds
		if err != nil {
			fmt.Fprintf(out, "  %s FAILED after %s: %v\n", name, time.Since(start).Round(time.Second), err)
			failures = append(failures, fmt.Errorf("%s: %w", name, err))
			return
		}
		fmt.Fprintf(out, "  %s finished in %s\n", name, time.Since(start).Round(time.Second))
	}

	run("nuclei-templates", func() error { return updateNuclei(ctx, out, st, o) })
	if !o.NoDownload {
		fetch := intel.NewFetcher()
		tmp := filepath.Join(o.Home, "feeds-tmp")
		defer os.RemoveAll(tmp)
		run("kev", func() error {
			fmt.Fprintln(out, "CISA KEV ...")
			n, changed, err := intel.SyncKEV(ctx, fetch, st, "")
			reportSync(out, "kev", n, changed, err)
			return err
		})
		run("epss", func() error {
			fmt.Fprintln(out, "EPSS ...")
			n, changed, err := intel.SyncEPSS(ctx, fetch, st, "")
			reportSync(out, "epss", n, changed, err)
			return err
		})
		run("exploitdb", func() error {
			fmt.Fprintln(out, "Exploit-DB index ...")
			n, changed, err := intel.SyncExploitDB(ctx, fetch, st, "")
			reportSync(out, "exploitdb", n, changed, err)
			return err
		})
		run("metasploit", func() error {
			fmt.Fprintln(out, "Metasploit module index ...")
			n, changed, err := intel.SyncMetasploit(ctx, fetch, st, "")
			reportSync(out, "metasploit", n, changed, err)
			return err
		})
		run("nvd", func() error {
			key := os.Getenv("NVD_API_KEY")
			if key == "" {
				fmt.Fprintln(out, "NVD (no API key: rate-limited; set NVD_API_KEY for a ~10x faster first sync) ...")
			} else {
				fmt.Fprintln(out, "NVD ...")
			}
			start := time.Now()
			n, err := intel.SyncNVD(ctx, fetch, st, intel.NVDConfig{APIKey: key, MaxPages: o.NVDPages,
				Logf: func(f string, a ...any) { fmt.Fprintf(out, f+"\n", a...) }})
			if err == nil {
				fmt.Fprintf(out, "  nvd: %d CVEs indexed (%s)\n", n, time.Since(start).Round(time.Second))
			}
			return err
		})
		run("cvelist", func() error {
			fmt.Fprintln(out, "cvelistV5 (version ranges for CVEs NVD has not analysed; ~700 MB download) ...")
			start := time.Now()
			n, changed, err := intel.SyncCVEList(ctx, fetch, st, "", tmp, o.CVEYear)
			if err == nil {
				if changed {
					fmt.Fprintf(out, "  cvelist: ranges added for %d CVEs (%s)\n", n, time.Since(start).Round(time.Second))
				} else {
					fmt.Fprintln(out, "  cvelist: already up to date")
				}
			}
			return err
		})
		run("apple", func() error {
			fmt.Fprintf(out, "Apple macOS security releases (last %d months) ...\n", o.AppleMonths)
			n, err := intel.SyncApple(ctx, fetch, st, "", o.AppleMonths, func(f string, a ...any) { fmt.Fprintf(out, f+"\n", a...) })
			if err == nil {
				fmt.Fprintf(out, "  apple: %d CVE fixes added\n", n)
			}
			return err
		})
		run("msrc", func() error {
			fmt.Fprintf(out, "Microsoft security bulletins (last %d months) ...\n", o.MSRCMonths)
			n, err := intel.SyncMSRC(ctx, fetch, st, "", o.MSRCMonths, func(f string, a ...any) { fmt.Fprintf(out, f+"\n", a...) })
			if err == nil {
				fmt.Fprintf(out, "  msrc: %d fixes added\n", n)
			}
			return err
		})
		run("osv", func() error {
			var errs []error
			for _, eco := range o.OSV {
				fmt.Fprintf(out, "OSV %s ...\n", eco)
				n, changed, err := intel.SyncOSVLog(ctx, fetch, st, "", eco, tmp, func(f string, a ...any) { fmt.Fprintf(out, f+"\n", a...) })
				reportSync(out, "osv:"+eco, n, changed, err)
				if err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", eco, err))
				}
				if ctx.Err() != nil {
					break
				}
			}
			return errors.Join(errs...)
		})
	} else if len(want) > 0 {
		fmt.Fprintln(out, "--no-download: only local indexing was performed")
	}
	if err := PrintStatus(ctx, out, st); err != nil {
		return err
	}
	return errors.Join(failures...)
}

func reportSync(out io.Writer, name string, n int, changed bool, err error) {
	switch {
	case err != nil:
	case changed:
		fmt.Fprintf(out, "  %s: %d records updated\n", name, n)
	default:
		fmt.Fprintf(out, "  %s: up to date (%d records)\n", name, n)
	}
}

func PrintStatus(ctx context.Context, out io.Writer, st *store.Store) error {
	feeds, err := st.ListFeeds(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "\nIndexed data:")
	if len(feeds) == 0 {
		fmt.Fprintln(out, "  (nothing yet: run babylon update-feeds)")
		return nil
	}
	sort.Slice(feeds, func(i, j int) bool { return feeds[i].Name < feeds[j].Name })
	for _, f := range feeds {
		age := ""
		if t, err := time.Parse(time.RFC3339, f.FetchedAt); err == nil {
			age = HumanAge(time.Since(t))
		}
		note := ""
		if f.Name == "nvd" && f.Detail != "" {
			note = "  PARTIAL: rerun update-feeds to continue"
		}
		if lim := staleAfter(f.Name); lim > 0 {
			if t, err := time.Parse(time.RFC3339, f.FetchedAt); err == nil && time.Since(t) > lim {
				note += "  STALE: scans may miss recent vulnerabilities, run update-feeds"
			}
		}
		fmt.Fprintf(out, "  %-22s %9d records  updated %s%s\n", f.Name, f.Count, age, note)
	}
	if cves, ranges, err := st.CountCVEs(ctx); err == nil && cves > 0 {
		fmt.Fprintf(out, "  (%d CVEs, %d affected-product ranges available to the matcher)\n", cves, ranges)
	}
	return nil
}

func HumanAge(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%dd ago", int(d.Hours()/24))
}

func updateNuclei(ctx context.Context, out io.Writer, st *store.Store, o Options) error {
	dir := NucleiDir(o.Home)
	if o.TemplatesDir != "" {
		abs, err := filepath.Abs(o.TemplatesDir)
		if err != nil {
			return err
		}
		if abs != dir {
			if err := linkTemplates(abs, dir); err != nil {
				return err
			}
		}
	}
	if !o.NoDownload {
		fmt.Fprintln(out, "Downloading nuclei-templates (needs network)...")
		if _, err := runner.Run(ctx, runner.Spec{
			Tool: "nuclei", Args: []string{"-update-templates", "-update-template-dir", dir, "-no-color"},
			Timeout: 20 * time.Minute, MaxStdout: 1 << 24,
		}); err != nil {
			return fmt.Errorf("template download failed: %w (use --no-download --templates-dir to index an existing checkout)", err)
		}
	}
	if _, err := os.Stat(dir); err != nil {
		return fmt.Errorf("no templates at %s: run without --no-download, or pass --templates-dir", dir)
	}

	fmt.Fprintf(out, "Indexing %s ...\n", dir)
	start := time.Now()
	var tpls []store.NucleiTemplate
	parsed, skipped, err := nuclei.IndexDir(dir, func(m nuclei.Meta) {
		tpls = append(tpls, store.NucleiTemplate{
			Path: m.Path, ID: m.ID, Name: m.Name, Severity: m.Severity, Protocols: m.Protocols, Tags: m.Tags,
			CVEs: m.CVEs, CVSS: m.CVSS, Vendor: m.Vendor, Product: m.Product, Verified: m.Verified,
		})
	})
	if err != nil {
		return err
	}
	if parsed == 0 {
		return fmt.Errorf("no templates found under %s", dir)
	}
	digest := TemplateDigest(dir, tpls)
	if o.TemplatesExpect != "" {
		if err := checkPin(o.TemplatesExpect, digest); err != nil {
			return err
		}
	}
	version := time.Now().UTC().Format("2006-01-02") + "+" + digest[:12]
	if err := st.ReplaceNucleiIndex(ctx, version, tpls); err != nil {
		return err
	}
	fmt.Fprintf(out, "Template checkout digest %s (pin with --templates-expect %s)\n", digest[:12], digest[:12])
	fmt.Fprintf(out, "Indexed %d templates (%d skipped) in %s\n", parsed, skipped, time.Since(start).Round(time.Millisecond))
	return nil
}

// TemplateDigest identifies the exact template set: the checkout's own .checksum manifest when Nuclei wrote
// one (path and content hash of every template), otherwise the sorted path and id of every indexed template.
func TemplateDigest(dir string, tpls []store.NucleiTemplate) string {
	h := sha256.New()
	if b, err := os.ReadFile(filepath.Join(dir, ".checksum")); err == nil && len(b) > 0 {
		h.Write([]byte("checksum\n"))
		// the manifest holds absolute paths; hash relative entries so a moved checkout keeps its identity
		for _, e := range strings.Split(string(b), ";") {
			if i := strings.LastIndexByte(e, ','); i > 0 {
				p := e[:i]
				if rel, err := filepath.Rel(dir, p); err == nil && !strings.HasPrefix(rel, "..") {
					p = rel
				}
				fmt.Fprintf(h, "%s,%s\n", p, e[i+1:])
			}
		}
		return hex.EncodeToString(h.Sum(nil))
	}
	lines := make([]string, 0, len(tpls))
	for _, t := range tpls {
		lines = append(lines, t.Path+"|"+t.ID+"|"+t.Severity)
	}
	sort.Strings(lines)
	h.Write([]byte("index\n" + strings.Join(lines, "\n")))
	return hex.EncodeToString(h.Sum(nil))
}

func checkPin(expect, digest string) error {
	expect = strings.ToLower(strings.TrimSpace(expect))
	if len(expect) < 8 {
		return fmt.Errorf("--templates-expect needs at least 8 hex characters")
	}
	if !strings.HasPrefix(digest, expect) {
		return fmt.Errorf("template checkout digest %s does not match the pinned %s: the index was not replaced", digest[:12], expect)
	}
	return nil
}

// linkTemplates points <home>/nuclei-templates at an existing checkout.
func linkTemplates(target, link string) error {
	if fi, err := os.Lstat(link); err == nil {
		if fi.Mode()&os.ModeSymlink == 0 {
			return fmt.Errorf("%s exists and is not a symlink; remove it or omit --templates-dir", link)
		}
		os.Remove(link)
	}
	return os.Symlink(target, link)
}

// NucleiDir is where the Nuclei template checkout lives under home.
func NucleiDir(home string) string { return filepath.Join(home, "nuclei-templates") }

// Thresholds say how old a feed may get before scans that depend on it are untrustworthy: stale data looks
// exactly like "no vulnerabilities". Values reflect how often each source publishes.
func staleAfter(name string) time.Duration {
	switch {
	case name == "kev" || name == "epss" || strings.HasPrefix(name, "osv:"):
		return 3 * 24 * time.Hour
	case name == "nvd" || name == "cvelist":
		return 7 * 24 * time.Hour
	case name == "nuclei-templates" || name == "exploitdb" || name == "metasploit":
		return 14 * 24 * time.Hour
	case name == "msrc" || name == "apple":
		return 35 * 24 * time.Hour
	}
	return 0 // sub-records such as apple:14.7.2 are not feeds of their own
}

// Status describes one indexed feed for display.
type Status struct {
	Name       string `json:"name"`
	Records    int    `json:"records"`
	FetchedAt  string `json:"fetched_at"`
	AgeSeconds int64  `json:"age_seconds"`
	Stale      bool   `json:"stale"`
	Partial    bool   `json:"partial"`
}

// Statuses lists every top-level feed with its age and whether it is past its freshness limit.
func Statuses(ctx context.Context, st *store.Store, now time.Time) ([]Status, error) {
	feeds, err := st.ListFeeds(ctx)
	if err != nil {
		return nil, err
	}
	var out []Status
	for _, f := range feeds {
		limit := staleAfter(f.Name)
		if limit == 0 {
			continue
		}
		s := Status{Name: f.Name, Records: f.Count, FetchedAt: f.FetchedAt, Partial: f.Name == "nvd" && f.Detail != ""}
		if t, err := time.Parse(time.RFC3339, f.FetchedAt); err == nil {
			age := now.Sub(t)
			s.AgeSeconds = int64(age.Seconds())
			s.Stale = age > limit
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// checkpoint folds the write-ahead log back into the database and truncates it. Best effort: it fails harmlessly
// while another connection is reading.
func checkpoint(st *store.Store) {
	_, _ = st.DB.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
}

// Freshness is one data-quality warning about the feeds a scan used.
type Freshness struct {
	Feed    string `json:"feed"`
	Problem string `json:"problem"` // stale | missing
	AgeDays int    `json:"age_days,omitempty"`
	Message string `json:"message"`
}

// Assess compares the feed snapshot taken at scan start with the freshness limits. Feeds that a scan did not depend
// on are not warned about: osv:<ecosystem> only counts for ecosystems that were audited, msrc for Windows, apple for
// macOS. kev and nvd are always relevant; a scan with no snapshot of them was matched against nothing.
func Assess(snap []store.FeedSnap, at time.Time, ecosystems []string, windows, mac bool) []Freshness {
	for i, e := range ecosystems { // "Debian:12" -> feed "osv:Debian"
		if j := strings.IndexByte(e, ':'); j > 0 {
			ecosystems[i] = e[:j]
		}
	}
	have := map[string]store.FeedSnap{}
	for _, f := range snap {
		have[f.Name] = f
	}
	relevant := func(name string) bool {
		switch {
		case strings.HasPrefix(name, "osv:"):
			for _, e := range ecosystems {
				if strings.EqualFold(name, "osv:"+e) {
					return true
				}
			}
			return false
		case name == "msrc":
			return windows
		case name == "apple":
			return mac
		case name == "nuclei-templates", name == "exploitdb", name == "metasploit":
			return false // add detection breadth, not correctness of a verdict
		}
		return true
	}
	var out []Freshness
	for _, req := range []string{"kev", "nvd"} {
		if _, ok := have[req]; !ok {
			out = append(out, Freshness{Feed: req, Problem: "missing", Message: req + " data was never downloaded; matches and exploited-in-the-wild flags are incomplete (run babylon update-feeds)"})
		}
	}
	for _, e := range ecosystems {
		if _, ok := have["osv:"+e]; !ok {
			out = append(out, Freshness{Feed: "osv:" + e, Problem: "missing", Message: "no advisory data for " + e + "; the package audit could not report missing patches"})
		}
	}
	names := make([]string, 0, len(have))
	for n := range have {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		lim := staleAfter(n)
		if lim == 0 || !relevant(n) {
			continue
		}
		t, err := time.Parse(time.RFC3339, have[n].FetchedAt)
		if err != nil || at.Sub(t) <= lim {
			continue
		}
		days := int(at.Sub(t).Hours() / 24)
		out = append(out, Freshness{Feed: n, Problem: "stale", AgeDays: days,
			Message: fmt.Sprintf("%s data was %d days old when the scan started (limit %d); vulnerabilities published since are not reported", n, days, int(lim.Hours()/24))})
	}
	return out
}
