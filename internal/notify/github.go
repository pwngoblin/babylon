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

// marker identifies a finding across scans: the same host, port and title is the same issue.
func marker(it Item) string {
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

// send opens an issue for each item that has no open issue yet. It returns how many were created.
func (g *GitHubIssues) send(ctx context.Context, m *Message) (int, error) {
	token := os.Getenv(g.TokenEnv)
	if token == "" {
		return 0, fmt.Errorf("github: environment variable %s is empty", g.TokenEnv)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	var repo struct {
		Private bool `json:"private"`
	}
	if err := g.call(ctx, token, http.MethodGet, "/repos/"+g.Repo, nil, &repo); err != nil {
		return 0, err
	}
	if !repo.Private && !g.AllowPublicRepo {
		return 0, fmt.Errorf("github: %s is a public repository; findings would be published. Use a private repository or set github_issues.allow_public_repo: true", g.Repo)
	}
	have := map[string]bool{}
	for page := 1; page <= 5; page++ {
		var issues []struct {
			Body string `json:"body"`
		}
		path := fmt.Sprintf("/repos/%s/issues?state=open&labels=%s&per_page=100&page=%d", g.Repo, url.QueryEscape(g.Labels[0]), page)
		if err := g.call(ctx, token, http.MethodGet, path, nil, &issues); err != nil {
			return 0, err
		}
		for _, is := range issues {
			if i := strings.Index(is.Body, "<!-- babylon-finding:"); i >= 0 {
				if j := strings.Index(is.Body[i:], " -->"); j > 0 {
					have[strings.TrimPrefix(is.Body[i+5:i+j], " ")] = true
				}
			}
		}
		if len(issues) < 100 {
			break
		}
	}
	created := 0
	for _, it := range m.New {
		mk := marker(it)
		if have[mk] {
			continue
		}
		where := it.Host
		if it.Port != 0 {
			where = fmt.Sprintf("%s:%d", it.Host, it.Port)
		}
		kev := ""
		if it.KEV {
			kev = "\n**Known exploited (CISA KEV).**\n"
		}
		body := fmt.Sprintf("<!-- %s -->\n**%s** on `%s`\n%s\nFirst seen in Babylon scan %d. Run `babylon scans explain %d --finding %d` for how it was found and how sure Babylon is.\n\n_Opened by Babylon. Close this issue when fixed; a finding that is still present is not re-opened as a duplicate while this one is open._\n",
			mk, strings.ToUpper(it.Severity), clean(where), kev, m.ScanID, m.ScanID, it.ID)
		title := fmt.Sprintf("[%s] %s: %s", strings.ToUpper(it.Severity), where, clean(it.Title))
		if len(title) > 250 {
			title = title[:250]
		}
		if err := g.call(ctx, token, http.MethodPost, "/repos/"+g.Repo+"/issues", map[string]any{"title": title, "body": body, "labels": g.Labels}, nil); err != nil {
			return created, err
		}
		have[mk] = true
		created++
	}
	return created, nil
}
