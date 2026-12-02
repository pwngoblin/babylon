package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeGitHub keeps a repo with open issues, like the API does.
type fakeGitHub struct {
	mu      sync.Mutex
	private bool
	issues  []map[string]any
	auth    []string
	posts   int
}

func (f *fakeGitHub) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.auth = append(f.auth, r.Header.Get("Authorization"))
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/ops":
			json.NewEncoder(w).Encode(map[string]any{"private": f.private})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/ops/issues":
			if r.URL.Query().Get("labels") != "babylon" || r.URL.Query().Get("state") != "open" {
				http.Error(w, "bad query", http.StatusBadRequest)
				return
			}
			json.NewEncoder(w).Encode(f.issues)
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/ops/issues":
			b, _ := io.ReadAll(r.Body)
			var is map[string]any
			json.Unmarshal(b, &is)
			f.posts++
			f.issues = append(f.issues, is)
			w.WriteHeader(http.StatusCreated)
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
	n, err := c.GitHub.send(context.Background(), ghMsg())
	if err != nil || n != 2 {
		t.Fatalf("created %d, err %v", n, err)
	}
	// the same findings in the next scan: the open issues are recognised
	n, err = c.GitHub.send(context.Background(), ghMsg())
	if err != nil || n != 0 || f.posts != 2 {
		t.Fatalf("second send created %d (posts %d), err %v", n, f.posts, err)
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
	if n, err := c.GitHub.send(context.Background(), ghMsg()); err != nil || n != 2 {
		t.Fatalf("allowed: %d %v", n, err)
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
