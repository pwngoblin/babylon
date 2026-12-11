package pack

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"babylon/internal/store"
)

// Found on a real Traefik in the lab: its entrypoint answers TLS (default certificate, 404) and plain HTTP (the API) on
// one port, Nmap reports the port as ssl, and the check that asked only over HTTPS missed the open API.
func TestHTTPChecksFallBackToPlainHTTPOnTLSMarkedPorts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/rawdata" {
			_, _ = w.Write([]byte(`{"routers":{}}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	host, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	p, _ := strconv.Atoi(port)

	defs, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	var traefik *Def
	for i := range defs {
		if defs[i].ID == "BBL-HTTP-0020" {
			traefik = &defs[i]
		}
	}
	if traefik == nil {
		t.Fatal("BBL-HTTP-0020 not found")
	}
	for _, tunnel := range []string{"", "ssl"} {
		ev, _, ok := traefik.runHTTP(context.Background(), host, store.ServiceInfo{Port: p, Proto: "tcp", Name: "http", Tunnel: tunnel})
		if !ok {
			t.Fatalf("tunnel %q: open Traefik API not found", tunnel)
		}
		if !strings.Contains(ev, "(http)") {
			t.Fatalf("tunnel %q: evidence does not name the scheme that answered: %q", tunnel, ev)
		}
	}
}
