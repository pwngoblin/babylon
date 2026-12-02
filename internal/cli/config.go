package cli

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"babylon/internal/secrets"
)

func newConfigCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "config", Short: "Local settings (the NVD API key)"}
	var home string
	var fromStdin bool
	set := &cobra.Command{
		Use:   "set-nvd-key",
		Short: "Save your NVD API key locally (hidden prompt); update-feeds then syncs NVD about 10x faster",
		Long: `Stores the key in <home>/secrets.json (mode 0600). That file lives in your data directory, outside any git
repository, and is not part of 'babylon backup'. The NVD_API_KEY environment variable, when set, takes precedence.

Only this one service key can be saved. Credentials for scanned hosts (SSH, WinRM, database) are never stored: they
come from environment variables per scan. Request a free key at https://nvd.nist.gov/developers/request-an-api-key`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			var key string
			switch {
			case fromStdin:
				line, err := bufio.NewReader(c.InOrStdin()).ReadString('\n')
				if err != nil && line == "" {
					return errors.New("no key on standard input")
				}
				key = line
			case term.IsTerminal(int(os.Stdin.Fd())):
				fmt.Fprint(c.ErrOrStderr(), "NVD API key (input hidden): ")
				b, err := term.ReadPassword(int(os.Stdin.Fd()))
				fmt.Fprintln(c.ErrOrStderr())
				if err != nil {
					return err
				}
				key = string(b)
			default:
				return errors.New("not a terminal: pipe the key in with --stdin")
			}
			key = strings.TrimSpace(key)
			if err := secrets.Set(home, secrets.NVDAPIKey, key); err != nil {
				return err
			}
			fmt.Fprintf(c.OutOrStdout(), "saved: %s (in %s)\n", secrets.Mask(key), secrets.File(home))
			return nil
		},
	}
	set.Flags().StringVar(&home, "home", defaultHome(), "data directory")
	set.Flags().BoolVar(&fromStdin, "stdin", false, "read the key from standard input instead of prompting")
	clearCmd := &cobra.Command{
		Use:   "clear-nvd-key",
		Short: "Remove the saved NVD API key",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if err := secrets.Clear(home, secrets.NVDAPIKey); err != nil {
				return err
			}
			fmt.Fprintln(c.OutOrStdout(), "removed from the secrets file (an NVD_API_KEY environment variable, if set, still applies)")
			return nil
		},
	}
	clearCmd.Flags().StringVar(&home, "home", defaultHome(), "data directory")
	show := &cobra.Command{
		Use:   "show",
		Short: "Show which settings are present (never the values)",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			fmt.Fprintf(c.OutOrStdout(), "nvd api key: %s\n", nvdKeyStatus(home))
			return nil
		},
	}
	show.Flags().StringVar(&home, "home", defaultHome(), "data directory")
	cmd.AddCommand(set, clearCmd, show)
	return cmd
}

// nvdKeyStatus describes where the NVD key comes from without revealing it.
func nvdKeyStatus(home string) string {
	v, src := secrets.Get(home, secrets.NVDAPIKey)
	if v == "" {
		return "not set (NVD syncs are rate-limited; `babylon config set-nvd-key`)"
	}
	return secrets.Mask(v) + " from the " + string(src)
}
