// Package web serves Babylon's local web UI and JSON API.
//
// A local service that can launch network scans must not be drivable by
// arbitrary websites open in the user's browser. Defences, in layers:
//   - binds to loopback only;
//   - a random per-run access token that can be exchanged exactly once for a separate random session id in an HttpOnly,
//     SameSite=Strict cookie (the token is then removed from the URL);
//   - Host header allowlist (blocks DNS rebinding);
//   - state-changing requests need a custom header (cross-origin pages cannot
//     send it without a CORS preflight, which is never granted) and a
//     same-origin Origin if one is sent;
//   - strict Content-Security-Policy; the UI never uses innerHTML.
package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"babylon/internal/app"
	"babylon/internal/feeds"
)

//go:embed static/*
var staticFS embed.FS

const (
	cookieName = "babylon_session"
	csrfHeader = "X-Babylon-Request"
	maxBody    = 1 << 20
)

// Server is the HTTP handler set.
type Server struct {
	app       *app.App
	token     string // bootstrap token from the printed URL; valid for one exchange only
	mu        sync.Mutex
	tokenUsed bool
	sessions  map[string]time.Time // session id -> expiry; the cookie never carries the bootstrap token
	hosts     map[string]bool
	mgr       *manager
	version   string
	static    http.Handler
	// feedJob runs the one allowed feed update; feedRun is feeds.Run, replaced in tests.
	feedJob *feedJob
	feedRun func(ctx context.Context, out io.Writer, o feeds.Options) error
}

// NewToken returns a fresh random access token.
func NewToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// New builds a server. listen is the host:port it is bound to; maxConcurrent
// bounds simultaneously running scans.
func New(a *app.App, token, listen, version string, maxConcurrent int) (*Server, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, fmt.Errorf("refusing to listen on %q: the web UI is loopback-only", host)
	}
	if len(token) < 32 {
		return nil, errors.New("access token too short")
	}
	hosts := map[string]bool{}
	for _, h := range []string{host, "localhost", "127.0.0.1", "[::1]"} {
		hosts[strings.ToLower(net.JoinHostPort(strings.Trim(h, "[]"), port))] = true
	}
	hosts["[::1]:"+port] = true
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		return nil, err
	}
	s := &Server{app: a, token: token, sessions: map[string]time.Time{}, hosts: hosts, version: version, mgr: newManager(a, maxConcurrent), static: http.FileServer(http.FS(sub)), feedJob: &feedJob{}}
	s.feedRun = func(ctx context.Context, out io.Writer, o feeds.Options) error { return feeds.Run(ctx, out, o, nil) }
	// A feed update holds a long database write; scans (manual or scheduled) wait for it instead of failing with a busy database.
	s.mgr.blocked = func() string {
		if s.feedJob.running() || s.externalUpdateRunning() {
			return "a feed update is running; wait for it to finish (Feeds page)"
		}
		return ""
	}
	return s, nil
}

// Manager exposes shutdown/recovery for the process owner.
func (s *Server) Shutdown() { s.shutdownFeeds(); s.mgr.shutdown() }

// RunScheduler starts due scheduled scans until ctx ends.
func (s *Server) RunScheduler(ctx context.Context) { s.mgr.runScheduler(ctx) }

// Handler returns the full handler with all protections applied.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/status", s.api(s.status))
	mux.HandleFunc("GET /api/feeds", s.api(s.feedsStatus))
	mux.HandleFunc("POST /api/feeds/update", s.api(s.feedsUpdate))
	mux.HandleFunc("POST /api/feeds/cancel", s.api(s.feedsCancel))
	mux.HandleFunc("GET /api/scans", s.api(s.listScans))
	mux.HandleFunc("POST /api/scans", s.api(s.createScan))
	mux.HandleFunc("GET /api/scans/{id}", s.api(s.getScan))
	mux.HandleFunc("GET /api/scans/{id}/report", s.api(s.getReport))
	mux.HandleFunc("GET /api/scans/{id}/explain", s.api(s.explain))
	mux.HandleFunc("GET /api/scans/{id}/export", s.api(s.export))
	mux.HandleFunc("POST /api/scans/{id}/cancel", s.api(s.cancelScan))
	mux.HandleFunc("POST /api/scans/{id}/resume", s.api(s.resumeScan))
	mux.HandleFunc("DELETE /api/scans/{id}", s.api(s.deleteScan))
	mux.HandleFunc("GET /api/schedules", s.api(s.listSchedules))
	mux.HandleFunc("POST /api/schedules", s.api(s.createSchedule))
	mux.HandleFunc("POST /api/schedules/{id}/toggle", s.api(s.toggleSchedule))
	mux.HandleFunc("DELETE /api/schedules/{id}", s.api(s.deleteSchedule))
	mux.HandleFunc("GET /api/diff", s.api(s.diff))
	mux.HandleFunc("GET /api/trends", s.api(s.trends))
	mux.HandleFunc("GET /api/assets", s.api(s.listAssets))
	mux.HandleFunc("POST /api/assets", s.api(s.updateAsset))
	mux.HandleFunc("GET /api/triage", s.api(s.listTriage))
	mux.HandleFunc("POST /api/triage", s.api(s.setTriage))
	mux.HandleFunc("DELETE /api/triage/{id}", s.api(s.removeTriage))
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { writeErr(w, http.StatusNotFound, "not found") })
	mux.HandleFunc("/", s.index)
	return s.protect(mux)
}

// protect applies headers, Host check and CSRF rules to every request.
func (s *Server) protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")

		if !s.hosts[strings.ToLower(r.Host)] { // DNS rebinding defence
			writeErr(w, http.StatusForbidden, "unexpected Host header")
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
		default:
			if r.Header.Get(csrfHeader) != "1" {
				writeErr(w, http.StatusForbidden, "missing "+csrfHeader+" header")
				return
			}
			if o := r.Header.Get("Origin"); o != "" && !strings.EqualFold(o, "http://"+r.Host) {
				writeErr(w, http.StatusForbidden, "cross-origin request refused")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		}
		next.ServeHTTP(w, r)
	})
}

// sessionTTL bounds how long a signed-in browser stays valid, enforced here and not only by the cookie.
const sessionTTL = 24 * time.Hour

func (s *Server) authed(r *http.Request) bool {
	c, err := r.Cookie(cookieName)
	if err != nil || c.Value == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.sessions[c.Value]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(s.sessions, c.Value)
		return false
	}
	return true
}

// newSession mints a session id and remembers it; expired sessions are dropped on the way.
func (s *Server) newSession() (string, error) {
	id, err := NewToken()
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, exp := range s.sessions {
		if now.After(exp) {
			delete(s.sessions, k)
		}
	}
	s.sessions[id] = now.Add(sessionTTL)
	return id, nil
}

// consumeToken checks the bootstrap token and burns it: the printed URL (which sits in terminal scrollback and
// shell history) cannot sign anyone in a second time.
func (s *Server) consumeToken(t string) (ok, alreadyUsed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if subtle.ConstantTimeCompare([]byte(t), []byte(s.token)) != 1 {
		return false, false
	}
	if s.tokenUsed {
		return false, true
	}
	s.tokenUsed = true
	return true, false
}

// index serves the SPA, and exchanges ?token= for the session cookie.
func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	if t := r.URL.Query().Get("token"); t != "" && r.URL.Path == "/" {
		ok, used := s.consumeToken(t)
		if used {
			http.Error(w, "this sign-in link was already used. If this browser is already signed in, open the address without ?token=. Otherwise restart `babylon serve` for a new link.", http.StatusForbidden)
			return
		}
		if !ok {
			http.Error(w, "invalid token", http.StatusForbidden)
			return
		}
		sid, err := s.newSession()
		if err != nil {
			http.Error(w, "cannot create a session", http.StatusInternalServerError)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: sid, Path: "/", HttpOnly: true,
			SameSite: http.SameSiteStrictMode, Expires: time.Now().Add(sessionTTL)})
		http.Redirect(w, r, "/", http.StatusSeeOther) // drop the token from the URL
		return
	}
	if !s.authed(r) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprintln(w, "Babylon: not signed in.\nOpen the URL printed by `babylon serve` (it contains a one-time access token).")
		return
	}
	s.static.ServeHTTP(w, r)
}

// api wraps a handler with authentication.
func (s *Server) api(fn func(http.ResponseWriter, *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.authed(r) {
			writeErr(w, http.StatusUnauthorized, "not signed in")
			return
		}
		fn(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
