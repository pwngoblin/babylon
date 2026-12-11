package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"babylon/internal/model"
	"babylon/internal/store"
)

// fakeGitHub keeps a repo with issues and comments, like the API does.
type fakeGitHub struct {
	mu       sync.Mutex
	private  bool
	issues   []map[string]any
	comments map[int][]string
	auth     []string
	posts    int
	log      []string // every request line, to check that no token reaches a URL
}

func (f *fakeGitHub) handler() http.Handler {
	issueRe := regexp.MustCompile(`^/repos/acme/ops/issues/(\d+)(/comments)?$`)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.auth = append(f.auth, r.Header.Get("Authorization"))
		f.log = append(f.log, r.Method+" "+r.URL.String())
		if f.comments == nil {
			f.comments = map[int][]string{}
		}
		body := func() map[string]any {
			b, _ := io.ReadAll(r.Body)
			var m map[string]any
			json.Unmarshal(b, &m)
			return m
		}
		m := issueRe.FindStringSubmatch(r.URL.Path)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/ops":
			json.NewEncoder(w).Encode(map[string]any{"private": f.private})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/ops/issues":
			if r.URL.Query().Get("labels") != "babylon" || r.URL.Query().Get("state") != "all" {
				http.Error(w, "bad query", http.StatusBadRequest)
				return
			}
			json.NewEncoder(w).Encode(f.issues)
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/ops/issues":
			is := body()
			f.posts++
			is["number"], is["state"] = len(f.issues)+1, "open"
			f.issues = append(f.issues, is)
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte("{}"))
		case m != nil && m[2] != "" && r.Method == http.MethodPost:
			n, _ := strconv.Atoi(m[1])
			f.comments[n] = append(f.comments[n], body()["body"].(string))
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte("{}"))
		case m != nil && m[2] == "" && r.Method == http.MethodPatch:
			n, _ := strconv.Atoi(m[1])
			f.issues[n-1]["state"] = body()["state"]
			w.Write([]byte("{}"))
		default:
			http.NotFound(w, r)
		}
	})
}

func ghCfg(url string) *Config {
	c := &Config{GitHub: &GitHubIssues{Repo: "acme/ops", TokenEnv: "BBL_GH_TOKEN", APIURL: url}, MinSeverity: "high"}
	return c
}

func ghMsg() *Message {
	return &Message{ScanID: 9, New: []Item{
		{ID: 1, Severity: "critical", Host: "10.0.0.5", Port: 80, Title: "CVE-2021-41773: Apache httpd 2.4.49", KEV: true},
		{ID: 2, Severity: "high", Host: "10.0.0.6", Title: "SSH weak\nalgorithms"},
	}}
}

func TestGitHubOpensOneIssuePerNewFindingAndNotTwice(t *testing.T) {
	f := &fakeGitHub{private: true}
	srv := httptest.NewServer(f.handler())
	defer srv.Close()
	t.Setenv("BBL_GH_TOKEN", "tok-123")
	c := ghCfg(srv.URL)
	if err := c.GitHub.validate(); err != nil {
		t.Fatal(err)
	}
	res, err := c.GitHub.send(context.Background(), ghMsg())
	if err != nil || res.Created != 2 {
		t.Fatalf("created %+v, err %v", res, err)
	}
	// the same findings reported new again (they were missing from a scan in between): comments, no duplicates
	res, err = c.GitHub.send(context.Background(), ghMsg())
	if err != nil || res.Created != 0 || res.Commented != 2 || f.posts != 2 || len(f.comments[1]) != 1 {
		t.Fatalf("second send %+v (posts %d), err %v", res, f.posts, err)
	}
	first := f.issues[0]
	body, _ := first["body"].(string)
	if !strings.Contains(body, "<!-- babylon-finding:") || strings.Contains(body, "evidence") || !strings.Contains(first["title"].(string), "[CRITICAL] 10.0.0.5:80") {
		t.Errorf("issue: %+v", first)
	}
	if strings.Contains(f.issues[1]["title"].(string), "\n") {
		t.Error("a line break in a finding title reached the issue title")
	}
	for _, a := range f.auth {
		if a != "Bearer tok-123" {
			t.Errorf("authorization = %q", a)
		}
	}
	for _, l := range f.log {
		if strings.Contains(l, "tok-123") {
			t.Errorf("the token reached a URL: %s", l)
		}
	}
}

func TestGitHubFollowsAFindingThroughItsLife(t *testing.T) {
	f := &fakeGitHub{private: true}
	srv := httptest.NewServer(f.handler())
	defer srv.Close()
	t.Setenv("BBL_GH_TOKEN", "tok")
	c := ghCfg(srv.URL)
	_ = c.GitHub.validate()
	ctx := context.Background()
	it := ghMsg().New[0]

	if res, err := c.GitHub.send(ctx, &Message{ScanID: 1, New: []Item{it}}); err != nil || res.Created != 1 {
		t.Fatalf("open: %+v %v", res, err)
	}
	// the title changes (a new version string): still the same issue
	renamed := it
	renamed.Title = "CVE-2021-41773: Apache httpd 2.4.49 (Debian package)"
	// a scan no longer sees it: a comment, the issue stays open
	if res, err := c.GitHub.send(ctx, &Message{ScanID: 2, ResolvedItems: []Item{renamed}}); err != nil || res.Commented != 1 || res.Closed != 0 {
		t.Fatalf("resolved: %+v %v", res, err)
	}
	if f.issues[0]["state"] != "open" || !strings.Contains(f.comments[1][0], "Not seen in Babylon scan 2") {
		t.Fatalf("after resolve: %+v %v", f.issues[0], f.comments)
	}
	// with close_resolved the issue is closed
	c.GitHub.CloseResolved = true
	if res, err := c.GitHub.send(ctx, &Message{ScanID: 3, ResolvedItems: []Item{it}}); err != nil || res.Closed != 1 || f.issues[0]["state"] != "closed" {
		t.Fatalf("close: %+v %v %+v", res, err, f.issues[0])
	}
	// it comes back: the closed issue is reopened, not duplicated
	if res, err := c.GitHub.send(ctx, &Message{ScanID: 4, New: []Item{renamed}}); err != nil || res.Reopened != 1 || res.Created != 0 {
		t.Fatalf("reopen: %+v %v", res, err)
	}
	if len(f.issues) != 1 || f.issues[0]["state"] != "open" || !strings.Contains(strings.Join(f.comments[1], "|"), "Reopened: Babylon scan 4") {
		t.Fatalf("after reopen: %+v %v", f.issues, f.comments)
	}
	// a resolved finding without an issue, and pull requests in the list, are left alone
	f.issues = append(f.issues, map[string]any{"number": 2, "state": "open", "body": "<!-- " + marker(Item{ID: 9}) + " -->", "pull_request": map[string]any{}})
	if res, err := c.GitHub.send(ctx, &Message{ScanID: 5, ResolvedItems: []Item{{ID: 9}, {ID: 10, Host: "x"}}}); err != nil || res != (SendResult{}) {
		t.Fatalf("nothing to do: %+v %v", res, err)
	}
}

func TestGitHubRecognisesIssuesOpenedBeforeIdMarkers(t *testing.T) {
	f := &fakeGitHub{private: true}
	srv := httptest.NewServer(f.handler())
	defer srv.Close()
	t.Setenv("BBL_GH_TOKEN", "tok")
	c := ghCfg(srv.URL)
	_ = c.GitHub.validate()
	it := ghMsg().New[0]
	f.issues = []map[string]any{{"number": 1, "state": "open", "body": "<!-- " + legacyMarker(it) + " -->\nold"}}
	if res, err := c.GitHub.send(context.Background(), &Message{ScanID: 7, New: []Item{it}}); err != nil || res.Created != 0 || res.Commented != 1 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestGitHubRefusesAPublicRepoUnlessAllowed(t *testing.T) {
	f := &fakeGitHub{private: false}
	srv := httptest.NewServer(f.handler())
	defer srv.Close()
	t.Setenv("BBL_GH_TOKEN", "tok")
	c := ghCfg(srv.URL)
	_ = c.GitHub.validate()
	if _, err := c.GitHub.send(context.Background(), ghMsg()); err == nil || !strings.Contains(err.Error(), "public repository") || f.posts != 0 {
		t.Fatalf("err %v, posts %d", err, f.posts)
	}
	c.GitHub.AllowPublicRepo = true
	if res, err := c.GitHub.send(context.Background(), ghMsg()); err != nil || res.Created != 2 {
		t.Fatalf("allowed: %+v %v", res, err)
	}
}

func TestGitHubErrorsNeverContainTheToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope tok-secret", http.StatusUnauthorized)
	}))
	defer srv.Close()
	t.Setenv("BBL_GH_TOKEN", "tok-secret")
	c := ghCfg(srv.URL)
	_ = c.GitHub.validate()
	_, err := c.GitHub.send(context.Background(), ghMsg())
	if err == nil || strings.Contains(err.Error(), "tok-secret") {
		t.Fatalf("err = %v", err)
	}
	t.Setenv("BBL_GH_TOKEN", "")
	if _, err := c.GitHub.send(context.Background(), ghMsg()); err == nil || !strings.Contains(err.Error(), "BBL_GH_TOKEN") {
		t.Fatalf("empty token: %v", err)
	}
}

func TestGitHubConfigValidation(t *testing.T) {
	ok := func() *GitHubIssues { return &GitHubIssues{Repo: "acme/ops", TokenEnv: "T"} }
	g := ok()
	if err := g.validate(); err != nil || g.APIURL != "https://api.github.com" || g.Labels[0] != "babylon" {
		t.Fatalf("defaults: %v %+v", err, g)
	}
	for name, mod := range map[string]func(*GitHubIssues){
		"repo without owner": func(g *GitHubIssues) { g.Repo = "ops" },
		"repo with path":     func(g *GitHubIssues) { g.Repo = "acme/ops/../x" },
		"no token env":       func(g *GitHubIssues) { g.TokenEnv = "" },
		"plain http remote":  func(g *GitHubIssues) { g.APIURL = "http://github.example.test" },
		"not a url":          func(g *GitHubIssues) { g.APIURL = "://" },
	} {
		g := ok()
		mod(g)
		if err := g.validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	g = ok()
	g.APIURL = "http://127.0.0.1:1234"
	if err := g.validate(); err != nil {
		t.Errorf("loopback http must be allowed for tests: %v", err)
	}
}

func TestResolvedOnlyScanUpdatesIssuesButSendsNoChatMessage(t *testing.T) {
	hooks := 0
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hooks++ }))
	defer hook.Close()
	f := &fakeGitHub{private: true}
	srv := httptest.NewServer(f.handler())
	defer srv.Close()
	t.Setenv("BBL_GH_TOKEN", "tok")
	c := cfg(t, "webhook: {url: '"+hook.URL+"'}\ngithub_issues: {repo: acme/ops, token_env: BBL_GH_TOKEN, api_url: '"+srv.URL+"'}\nmin_severity: high\n")
	row := store.FindingRow{ID: 1, Address: "10.0.0.5", Port: 80, Title: "x", Severity: "high", Confidence: model.ConfConfirmed}
	m := c.Build(2, nil, store.ScanDiff{Resolved: []store.FindingRow{row}})
	if m == nil || len(m.ResolvedItems) != 1 || len(m.New) != 0 {
		t.Fatalf("message: %+v", m)
	}
	if err := c.Send(context.Background(), m); err != nil || hooks != 0 {
		t.Fatalf("err %v, webhook calls %d", err, hooks)
	}
	// without github_issues a resolved-only scan builds nothing, as before
	c = cfg(t, "webhook: {url: '"+hook.URL+"'}\n")
	if m := c.Build(2, nil, store.ScanDiff{Resolved: []store.FindingRow{row}}); m != nil {
		t.Fatalf("webhook-only: %+v", m)
	}
}
