package intel

import "testing"

func TestGithubTokenOnlyGoesToTheGithubAPI(t *testing.T) {
	if h := githubAPIHeaders(CVEListAPI, "tok"); h["Authorization"] != "Bearer tok" {
		t.Errorf("token not sent to the GitHub API: %v", h)
	}
	for _, u := range []string{"http://api.github.com/x", "https://evil.example/api.github.com", "https://api.github.com.evil.example/x", "http://127.0.0.1:1/x"} {
		if h := githubAPIHeaders(u, "tok"); h["Authorization"] != "" {
			t.Errorf("token leaked to %s", u)
		}
	}
	if h := githubAPIHeaders(CVEListAPI, ""); h["Authorization"] != "" {
		t.Error("an empty token must not produce a header")
	}
}
