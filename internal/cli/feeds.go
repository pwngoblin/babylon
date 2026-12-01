package cli

import (
	"strings"

	"github.com/spf13/cobra"

	"babylon/internal/feeds"
)

func newFeedsCmd() *cobra.Command {
	o := feeds.DefaultOptions(defaultHome())
	cmd := &cobra.Command{
		Use:   "update-feeds",
		Short: "Download and index vulnerability data (Nuclei templates, NVD, CISA KEV, EPSS, OSV)",
		Long: `Updates local detection data so scans run without outside network access.

  nuclei-templates  community checks, indexed so scans select only relevant ones
  kev               CISA Known Exploited Vulnerabilities
  epss              FIRST exploit-prediction scores
  nvd               NVD CVE + affected product/version ranges (powers version matching)
  cvelist           CVE Program records: version ranges for CVEs NVD has not analysed yet
  osv               OSV.dev ecosystem dumps (Debian, Ubuntu, Alpine, Rocky, Alma, PyPI, npm, Go)
  msrc              Microsoft security bulletins: Windows fix revisions (powers the Windows patch audit)
  apple             Apple macOS security releases: CVEs fixed per release (powers the macOS patch audit)
  exploitdb         Exploit-DB index: which CVEs have a public exploit (metadata only, no code)
  metasploit        Metasploit module index: which CVEs have a module (metadata only, no code)

Downloads are conditional (ETag / Last-Modified), so repeat runs are quick. The
first NVD sync pages through ~430k CVEs: about 25 minutes without an API key,
a few minutes with one (set NVD_API_KEY; free at nvd.nist.gov). It is
resumable: interrupt and rerun to continue. Later runs fetch only changes.

Use --no-download with --templates-dir to index an existing Nuclei checkout offline.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return feeds.Run(cmd.Context(), cmd.OutOrStdout(), o, nil)
		},
	}
	f := cmd.Flags()
	f.StringVar(&o.Home, "home", o.Home, "data directory")
	f.StringSliceVar(&o.Only, "only", nil, "limit to these feeds ("+strings.Join(feeds.All, ", ")+")")
	f.StringVar(&o.TemplatesExpect, "templates-expect", "", "pin the Nuclei template checkout to this digest (printed by an earlier update); refuse to index a different one (use with --no-download)")
	f.StringVar(&o.TemplatesDir, "templates-dir", "", "use this nuclei-templates checkout instead of <home>/nuclei-templates")
	f.BoolVar(&o.NoDownload, "no-download", false, "index only; do not contact the network")
	f.StringSliceVar(&o.OSV, "osv-ecosystems", o.OSV, "OSV ecosystems to fetch")
	f.IntVar(&o.NVDPages, "nvd-pages", 0, "stop the NVD download after this many pages of 2000 (seed a partial index; rerun to continue)")
	f.IntVar(&o.CVEYear, "cvelist-from-year", 2024, "cvelistV5: import records from this CVE year onward")
	f.IntVar(&o.MSRCMonths, "msrc-months", 12, "msrc: how many recent monthly bulletins to download (each is about 30 MB)")
	f.IntVar(&o.AppleMonths, "apple-months", 24, "apple: how many months of macOS releases to read (one small page per release)")
	f.BoolVar(&o.Status, "status", false, "show what is indexed and how old it is, then exit")
	return cmd
}
