package notify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// GitHubIssues is the optional section of notify.yaml that opens one GitHub issue per new notifiable finding.
//
// A finding is a vulnerability report about your own hosts, so by default Babylon refuses to open issues in a PUBLIC
// repository (it asks GitHub first); allow_public_repo: true overrides that knowingly. The token comes from the
// environment variable named by token_env, never from the file. Issues carry the title, host:port, severity and scan
// id only: no evidence, no raw output.
type GitHubIssues struct {
	Repo            string   `yaml:"repo"`      // owner/name
	TokenEnv        string   `yaml:"token_env"` // environment variable holding a token that may create issues
	APIURL          string   `yaml:"api_url"`   // default https://api.github.com (GitHub Enterprise: https://host/api/v3)
	Labels          []string `yaml:"labels"`    // default [babylon]
	AllowPublicRepo bool     `yaml:"allow_public_repo"`
	// CloseResolved closes a finding's issue when a later scan no longer sees it. Off by default: "not seen" can also
	// mean the scan did not reach the host, so by default Babylon only comments and leaves closing to a person.
	CloseResolved bool `yaml:"close_resolved"`
}

var repoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

func (g *GitHubIssues) enabled() bool { return g != nil && g.Repo != "" }

func (g *GitHubIssues) validate() error {
	if !repoRe.MatchString(g.Repo) {
		return errors.New("github_issues.repo must look like owner/name")
	}
	if g.TokenEnv == "" {
		return errors.New("github_issues.token_env is required (the name of the environment variable that holds the token)")
	}
	if g.APIURL == "" {
		g.APIURL = "https://api.github.com"
	}
	u, err := url.Parse(g.APIURL)
	if err != nil || u.Host == "" {
		return errors.New("github_issues.api_url must be a URL")
	}
	loopback := false
	if h, _, err := net.SplitHostPort(u.Host); err == nil {
		loopback = h == "127.0.0.1" || h == "localhost" || h == "::1"
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback) {
		return errors.New("github_issues.api_url must be https (http only for a loopback test server)")
	}
	g.APIURL = strings.TrimRight(g.APIURL, "/")
	if len(g.Labels) == 0 {
		g.Labels = []string{"babylon"}
	}
	return nil
}

// marker identifies a finding across scans by its finding id (one per fingerprint in this database), so a title that
// changes between scans (a new version string) still finds the same issue.
func marker(it Item) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|id:%d", it.Host, it.Port, it.ID)))
	return "babylon-finding:" + hex.EncodeToString(h[:10])
}

// legacyMarker is the identity issues were opened with before 2026-12-11 (host, port and title); still recognised.
func legacyMarker(it Item) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%s", it.Host, it.Port, it.Title)))
	return "babylon-finding:" + hex.EncodeToString(h[:10])
}

func (g *GitHubIssues) call(ctx context.Context, token, method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, g.APIURL+path, rd)
	if err != nil {
		return errors.New("github: invalid request")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := (&http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		return fmt.Errorf("github: %s %s failed", method, strings.SplitN(path, "?", 2)[0])
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("github: %s %s answered HTTP %d", method, strings.SplitN(path, "?", 2)[0], resp.StatusCode)
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

type ghIssue struct {
	Number int    `json:"number"`
	State  string `json:"state"`
	Body   string `json:"body"`
	PR     any    `json:"pull_request"`
}

// SendResult counts what one send did.
type SendResult struct{ Created, Reopened, Commented, Closed int }

// send keeps one issue per notifiable finding: it opens one for a finding seen for the first time, reopens a closed
// one when the finding comes back (a regression, not a duplicate), comments on an open one when the finding
// reappears, and notes on the open issue when a scan no longer sees the finding (closing it only with close_resolved).
func (g *GitHubIssues) send(ctx context.Context, m *Message) (SendResult, error) {
	var res SendResult
	token := os.Getenv(g.TokenEnv)
	if token == "" {
		return res, fmt.Errorf("github: environment variable %s is empty", g.TokenEnv)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	var repo struct {
		Private bool `json:"private"`
	}
	if err := g.call(ctx, token, http.MethodGet, "/repos/"+g.Repo, nil, &repo); err != nil {
		return res, err
	}
	if !repo.Private && !g.AllowPublicRepo {
		return res, fmt.Errorf("github: %s is a public repository; findings would be published. Use a private repository or set github_issues.allow_public_repo: true", g.Repo)
	}
	// Every issue with the label, open and closed; an open issue wins over a closed one with the same marker.
	have := map[string]ghIssue{}
	for page := 1; page <= 10; page++ {
		var issues []ghIssue
		path := fmt.Sprintf("/repos/%s/issues?state=all&labels=%s&per_page=100&page=%d", g.Repo, url.QueryEscape(g.Labels[0]), page)
		if err := g.call(ctx, token, http.MethodGet, path, nil, &issues); err != nil {
			return res, err
		}
		for _, is := range issues {
			if is.PR != nil {
				continue
			}
			if i := strings.Index(is.Body, "<!-- babylon-finding:"); i >= 0 {
				if j := strings.Index(is.Body[i:], " -->"); j > 0 {
					mk := strings.TrimPrefix(is.Body[i+5:i+j], " ")
					if old, ok := have[mk]; !ok || old.State != "open" {
						have[mk] = is
					}
				}
			}
		}
		if len(issues) < 100 {
			break
		}
	}
	find := func(it Item) (ghIssue, bool) {
		if is, ok := have[marker(it)]; ok {
			return is, true
		}
		is, ok := have[legacyMarker(it)]
		return is, ok
	}
	comment := func(n int, text string) error {
		return g.call(ctx, token, http.MethodPost, fmt.Sprintf("/repos/%s/issues/%d/comments", g.Repo, n), map[string]any{"body": text}, nil)
	}
	setState := func(n int, state string) error {
		return g.call(ctx, token, http.MethodPatch, fmt.Sprintf("/repos/%s/issues/%d", g.Repo, n), map[string]any{"state": state}, nil)
	}
	for _, it := range m.New {
		if is, ok := find(it); ok {
			if is.State == "open" {
				if err := comment(is.Number, fmt.Sprintf("Seen again in Babylon scan %d after an earlier scan did not see it.", m.ScanID)); err != nil {
					return res, err
				}
				res.Commented++
				continue
			}
			if err := setState(is.Number, "open"); err != nil {
				return res, err
			}
			if err := comment(is.Number, fmt.Sprintf("Reopened: Babylon scan %d found this again after the issue was closed.", m.ScanID)); err != nil {
				return res, err
			}
			res.Reopened++
			continue
		}
		mk := marker(it)
		where := it.Host
		if it.Port != 0 {
			where = fmt.Sprintf("%s:%d", it.Host, it.Port)
		}
		kev := ""
		if it.KEV {
			kev = "\n**Known exploited (CISA KEV).**\n"
		}
		body := fmt.Sprintf("<!-- %s -->\n**%s** on `%s`\n%s\nFirst seen in Babylon scan %d. Run `babylon scans explain %d --finding %d` for how it was found and how sure Babylon is.\n\n_Opened by Babylon. Babylon comments here when a later scan no longer sees the finding, and reopens this issue if it comes back after being closed._\n",
			mk, strings.ToUpper(it.Severity), clean(where), kev, m.ScanID, m.ScanID, it.ID)
		title := fmt.Sprintf("[%s] %s: %s", strings.ToUpper(it.Severity), where, clean(it.Title))
		if len(title) > 250 {
			title = title[:250]
		}
		if err := g.call(ctx, token, http.MethodPost, "/repos/"+g.Repo+"/issues", map[string]any{"title": title, "body": body, "labels": g.Labels}, nil); err != nil {
			return res, err
		}
		have[mk] = ghIssue{State: "open"}
		res.Created++
	}
	for _, it := range m.ResolvedItems {
		is, ok := find(it)
		if !ok || is.State != "open" || is.Number == 0 {
			continue
		}
		text := fmt.Sprintf("Not seen in Babylon scan %d. If that scan covered this host and port, the finding is fixed.", m.ScanID)
		if g.CloseResolved {
			text += " Closed by Babylon (close_resolved); it will be reopened if a later scan finds it again."
		} else {
			text += " Close this issue once you have confirmed it."
		}
		if err := comment(is.Number, text); err != nil {
			return res, err
		}
		res.Commented++
		if g.CloseResolved {
			if err := setState(is.Number, "closed"); err != nil {
				return res, err
			}
			res.Closed++
		}
	}
	return res, nil
}
