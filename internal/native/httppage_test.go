package native

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"babylon/internal/store"
)

func pageEnv(t *testing.T, h http.HandlerFunc) *Env {
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	p, _ := strconv.Atoi(port)
	return &Env{Address: host, Services: []store.ServiceInfo{{Port: p, Proto: "tcp", Name: "http"}}}
}

func keys(fs []Finding) map[string]bool {
	m := map[string]bool{}
	for _, f := range fs {
		m[f.Key] = true
	}
	return m
}

func TestHTTPPageLoginOverHTTPFramable(t *testing.T) {
	e := pageEnv(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><form method=post action="/auth"><input name=u><input type="password" name=p></form></html>`))
	})
	got := keys(httpPage.Run(e))
	if !got["clickjacking"] || !got["cleartext-credentials"] {
		t.Fatalf("got %v", got)
	}
}

func TestHTTPPageProtected(t *testing.T) {
	e := pageEnv(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Write([]byte(`<html><form action="https://sso.example/login"><input type=password></form></html>`))
	})
	if got := httpPage.Run(e); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestHTTPPageNeverLeavesTheService(t *testing.T) {
	e := pageEnv(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://198.51.100.7/", http.StatusFound)
	})
	if got := httpPage.Run(e); len(got) != 0 {
		t.Fatalf("followed a redirect off the target: %+v", got)
	}
}

func TestHTTPPageIgnoresNonHTML(t *testing.T) {
	e := pageEnv(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true}`))
	})
	if got := httpPage.Run(e); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}
