package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"babylon/internal/feeds"
)

type feedsResp struct {
	Feeds []feeds.Status `json:"feeds"`
	Job   feedJobOut     `json:"job"`
}

func (hn *harness) feedsState() feedsResp {
	hn.t.Helper()
	rr := hn.do("GET", "/api/feeds", "")
	if rr.Code != 200 {
		hn.t.Fatalf("GET /api/feeds = %d %s", rr.Code, rr.Body)
	}
	var r feedsResp
	if err := json.Unmarshal(rr.Body.Bytes(), &r); err != nil {
		hn.t.Fatal(err)
	}
	return r
}

func (hn *harness) waitJob(state string) feedsResp {
	hn.t.Helper()
	for i := 0; i < 200; i++ {
		if r := hn.feedsState(); r.Job.State == state {
			return r
		}
		time.Sleep(10 * time.Millisecond)
	}
	hn.t.Fatalf("job never reached %q: %+v", state, hn.feedsState().Job)
	return feedsResp{}
}

func TestFeedUpdateStreamsProgressAndExcludesScans(t *testing.T) {
	h := newHarness(t)
	release := make(chan struct{})
	h.srv.feedRun = func(ctx context.Context, out io.Writer, o feeds.Options) error {
		fmt.Fprintf(out, "OSV Debian ...\n  ... osv still working (15s elapsed)\n")
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if r := h.feedsState(); r.Job.State != "idle" || r.Feeds == nil {
		t.Fatalf("fresh server: %+v", r)
	}
	if rr := h.do("POST", "/api/feeds/update", `{"only":["osv"]}`); rr.Code != 202 {
		t.Fatalf("start = %d %s", rr.Code, rr.Body)
	}
	r := h.waitJob("running")
	for i := 0; i < 200 && len(h.feedsState().Job.Log) < 2; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	r = h.feedsState()
	if len(r.Job.Log) < 2 || !strings.Contains(r.Job.Log[1], "still working") || r.Job.Only[0] != "osv" {
		t.Fatalf("progress lines must reach the UI: %+v", r.Job)
	}
	if rr := h.do("POST", "/api/feeds/update", `{"only":["kev"]}`); rr.Code != 409 {
		t.Fatalf("second update while running = %d, want 409", rr.Code)
	}
	id, _ := h.app.St.CreateScan(context.Background(), "", "basic", []string{"10.0.0.5"}, map[string]any{})
	if err := h.srv.mgr.start(id); err == nil || !strings.Contains(err.Error(), "feed update") {
		t.Fatalf("a scan must not start during a feed update: %v", err)
	}
	close(release)
	if r := h.waitJob("done"); r.Job.FinishedAt == "" {
		t.Fatalf("finished job needs a finish time: %+v", r.Job)
	}
}

func TestFeedUpdateRefusedWhileAScanRuns(t *testing.T) {
	h := newHarness(t)
	h.srv.feedRun = func(context.Context, io.Writer, feeds.Options) error { t.Error("must not run"); return nil }
	h.srv.mgr.mu.Lock()
	h.srv.mgr.running[1] = func() {}
	h.srv.mgr.mu.Unlock()
	rr := h.do("POST", "/api/feeds/update", `{"only":["kev"]}`)
	if rr.Code != 409 || !strings.Contains(rr.Body.String(), "scan is running") {
		t.Fatalf("= %d %s", rr.Code, rr.Body)
	}
	if h.feedsState().Job.State == "running" {
		t.Fatal("a refused update must not leave the job marked running")
	}
	h.srv.mgr.mu.Lock()
	delete(h.srv.mgr.running, 1)
	h.srv.mgr.mu.Unlock()
}

func TestFeedUpdateValidationAndCancel(t *testing.T) {
	h := newHarness(t)
	h.srv.feedRun = func(ctx context.Context, out io.Writer, o feeds.Options) error { <-ctx.Done(); return ctx.Err() }
	for _, body := range []string{`{"only":["nope"]}`, `{"only":[]}`, `{}`, `{"only":["kev"],"extra":1}`, `not json`} {
		if rr := h.do("POST", "/api/feeds/update", body); rr.Code != 400 {
			t.Errorf("%s = %d, want 400", body, rr.Code)
		}
	}
	if rr := h.do("POST", "/api/feeds/cancel", ""); rr.Code != 409 {
		t.Errorf("cancel with nothing running = %d", rr.Code)
	}
	if rr := h.do("POST", "/api/feeds/update", `{"only":["kev"]}`, withHeader(csrfHeader, "")); rr.Code != 403 {
		t.Errorf("update without the CSRF header = %d, want 403", rr.Code)
	}
	if rr := h.do("POST", "/api/feeds/update", `{"only":["kev"]}`); rr.Code != 202 {
		t.Fatalf("start = %d", rr.Code)
	}
	h.waitJob("running")
	if rr := h.do("POST", "/api/feeds/cancel", ""); rr.Code != 202 {
		t.Fatalf("cancel = %d", rr.Code)
	}
	h.waitJob("cancelled")
}

func TestFeedUpdateFailureIsReported(t *testing.T) {
	h := newHarness(t)
	h.srv.feedRun = func(context.Context, io.Writer, feeds.Options) error { return fmt.Errorf("osv: network down") }
	h.do("POST", "/api/feeds/update", `{"only":["osv"]}`)
	if r := h.waitJob("failed"); !strings.Contains(r.Job.Error, "network down") {
		t.Fatalf("%+v", r.Job)
	}
}

func writeUpdateFile(t *testing.T, home string, u feeds.Update) {
	t.Helper()
	b, _ := json.Marshal(u)
	if err := os.WriteFile(filepath.Join(home, "feed-update.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAnUpdateStartedFromTheCommandLineIsVisibleAndExcludesScans(t *testing.T) {
	h := newHarness(t)
	h.srv.feedRun = func(context.Context, io.Writer, feeds.Options) error { t.Error("must not run"); return nil }
	now := time.Now().UTC().Format(time.RFC3339)
	writeUpdateFile(t, h.app.Home, feeds.Update{PID: 4242, State: "running", StartedAt: now, UpdatedAt: now, Only: []string{"osv"}, Log: []string{"OSV Ubuntu ...", "  ... osv still working (45s elapsed)"}})
	r := h.feedsState()
	if r.Job.State != "running" || !r.Job.External || len(r.Job.Log) != 2 {
		t.Fatalf("a CLI update must show in the UI: %+v", r.Job)
	}
	if rr := h.do("POST", "/api/feeds/update", `{"only":["kev"]}`); rr.Code != 409 || !strings.Contains(rr.Body.String(), "command line") {
		t.Fatalf("= %d %s", rr.Code, rr.Body)
	}
	id, _ := h.app.St.CreateScan(context.Background(), "", "basic", []string{"10.0.0.5"}, map[string]any{})
	if err := h.srv.mgr.start(id); err == nil || !strings.Contains(err.Error(), "feed update") {
		t.Fatalf("a scan must not start during a command-line update: %v", err)
	}
	if h.feedsState().Job.State != "running" {
		t.Fatal("a refused start must not change what is shown")
	}
}

func TestAnInterruptedCommandLineUpdateIsShownButDoesNotBlock(t *testing.T) {
	h := newHarness(t)
	old := time.Now().Add(-10 * time.Minute).UTC().Format(time.RFC3339)
	writeUpdateFile(t, h.app.Home, feeds.Update{PID: 1, State: "running", StartedAt: old, UpdatedAt: old, Only: []string{"osv"}, Log: []string{"x"}})
	if r := h.feedsState(); r.Job.State != "interrupted" || !r.Job.External {
		t.Fatalf("%+v", r.Job)
	}
	h.srv.feedRun = func(context.Context, io.Writer, feeds.Options) error { return nil }
	if rr := h.do("POST", "/api/feeds/update", `{"only":["kev"]}`); rr.Code != 202 {
		t.Fatalf("a dead update must not block a new one: %d %s", rr.Code, rr.Body)
	}
}
