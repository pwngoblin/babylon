package feeds

import (
	"context"
	"fmt"
	"strings"
	"time"

	"babylon/internal/store"
)

// MinRangeShare is the share of recently published CVEs that must carry a usable affected-version range. Below it,
// version matching silently misses a large part of new vulnerabilities (NVD analysis lags behind publication).
const MinRangeShare = 0.75

// Health is one line of the data-health check used by `babylon doctor`.
type Health struct {
	Level   string // ok | warn | info
	Message string
}

// CheckHealth reports on the local data: missing or stale feeds, the usable-range share of recent CVEs, and the
// identity of the Nuclei template set. It reads the database only.
func CheckHealth(ctx context.Context, st *store.Store, now time.Time) ([]Health, error) {
	sts, err := Statuses(ctx, st, now)
	if err != nil {
		return nil, err
	}
	have := map[string]Status{}
	for _, s := range sts {
		have[s.Name] = s
	}
	var out []Health
	for _, req := range []string{"kev", "nvd"} {
		if _, ok := have[req]; !ok {
			out = append(out, Health{"warn", req + ": never downloaded (run babylon update-feeds); scans will report incomplete results"})
		}
	}
	stale := 0
	for _, s := range sts {
		switch {
		case s.Partial:
			out = append(out, Health{"warn", s.Name + ": partial download, rerun babylon update-feeds to continue"})
		case s.Stale:
			stale++
			out = append(out, Health{"warn", fmt.Sprintf("%s: updated %s, past its freshness limit of %s", s.Name, HumanAge(time.Duration(s.AgeSeconds)*time.Second), HumanAge(staleAfter(s.Name)))})
		}
	}
	if stale == 0 && len(sts) > 0 {
		out = append(out, Health{"ok", fmt.Sprintf("%d feeds, none past their freshness limit", len(sts))})
	}
	if _, ok := have["nvd"]; ok {
		since := now.AddDate(-1, 0, 0).Format("2006-01-02")
		total, with, err := st.CVECoverage(ctx, since)
		if err == nil && total > 0 {
			share := float64(with) / float64(total)
			msg := fmt.Sprintf("%.0f%% of the %d CVEs published since %s have a usable version range", share*100, total, since)
			if share < MinRangeShare {
				out = append(out, Health{"warn", msg + " (below " + fmt.Sprintf("%.0f%%", MinRangeShare*100) + "): version matching will miss many recent CVEs; run update-feeds --only nvd,cvelist"})
			} else {
				out = append(out, Health{"ok", msg})
			}
		}
	}
	if f, ok, _ := st.GetFeed(ctx, "nuclei-templates"); ok {
		v := f.Version
		if i := strings.IndexByte(v, '+'); i > 0 {
			out = append(out, Health{"info", fmt.Sprintf("nuclei templates: %d, checkout digest %s (pin with update-feeds --no-download --templates-expect %s)", f.Count, v[i+1:], v[i+1:])})
		} else {
			out = append(out, Health{"info", fmt.Sprintf("nuclei templates: %d, indexed %s (no digest: run update-feeds --only nuclei-templates once to record it)", f.Count, v)})
		}
	}
	return out, nil
}
