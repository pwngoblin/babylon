package feeds

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"babylon/internal/store"
)

func TestStaleAfterRules(t *testing.T) {
	cases := map[string]time.Duration{"kev": 72 * time.Hour, "osv:Debian": 72 * time.Hour, "nvd": 7 * 24 * time.Hour,
		"nuclei-templates": 14 * 24 * time.Hour, "msrc": 35 * 24 * time.Hour, "apple": 35 * 24 * time.Hour, "apple:14.7.2": 0, "unknown": 0}
	for name, want := range cases {
		if got := staleAfter(name); got != want {
			t.Errorf("staleAfter(%q)=%v want %v", name, got, want)
		}
	}
}

func TestHeartbeatSpeaksWhileAFeedIsBusyAndStopsAfter(t *testing.T) {
	old := HeartbeatEvery
	HeartbeatEvery = 5 * time.Millisecond
	defer func() { HeartbeatEvery = old }()
	var b syncBuf
	stop := heartbeat(&b, "osv")
	time.Sleep(40 * time.Millisecond)
	stop()
	n := strings.Count(b.String(), "osv still working")
	if n < 2 {
		t.Fatalf("expected repeated heartbeats, got %d: %q", n, b.String())
	}
	time.Sleep(30 * time.Millisecond)
	if strings.Count(b.String(), "osv still working") != n {
		t.Fatal("heartbeat kept writing after stop")
	}
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func TestTrackingRecordsProgressAndRefusesAnOverlappingUpdate(t *testing.T) {
	home := t.TempDir()
	var sink syncBuf
	tr, err := beginTracking(home, &sink, []string{"osv"})
	if err != nil {
		t.Fatal(err)
	}
	// A different live update must be refused; ours is recorded as running with its log lines.
	tr.Write([]byte("OSV Debian ...\n  Debian: parsed 5 advisories\n"))
	tr.mu.Lock()
	tr.flushLocked()
	tr.mu.Unlock()
	u := ReadUpdate(home, time.Now())
	if u == nil || !u.Live(time.Now()) || len(u.Log) != 2 || u.Only[0] != "osv" {
		t.Fatalf("progress file: %+v", u)
	}
	if !strings.Contains(sink.String(), "Debian: parsed") {
		t.Error("output must still reach the real writer")
	}
	u.PID = 999999 // pretend another process wrote it
	tr.mu.Lock()
	tr.u.PID = 999999
	tr.flushLocked()
	tr.mu.Unlock()
	if _, err := beginTracking(home, &sink, []string{"kev"}); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("an overlapping update must be refused: %v", err)
	}
	tr.finish(nil)
	if u := ReadUpdate(home, time.Now()); u.State != "done" || u.FinishedAt == "" {
		t.Fatalf("finished: %+v", u)
	}
	if _, err := beginTracking(home, &sink, []string{"kev"}); err != nil {
		t.Fatalf("after a finished update a new one may start: %v", err)
	}
}

func TestADeadUpdateIsReportedInterruptedNotRunning(t *testing.T) {
	home := t.TempDir()
	var sink syncBuf
	tr, _ := beginTracking(home, &sink, []string{"osv"})
	tr.mu.Lock()
	tr.u.UpdatedAt = time.Now().Add(-5 * time.Minute).UTC().Format(time.RFC3339) // stopped writing
	b, _ := json.Marshal(tr.u)
	tr.mu.Unlock()
	os.WriteFile(filepath.Join(home, statusFileName), b, 0o600)
	u := ReadUpdate(home, time.Now())
	if u.State != "interrupted" || u.Live(time.Now()) {
		t.Fatalf("%+v", u)
	}
	if _, err := beginTracking(home, &sink, []string{"kev"}); err != nil {
		t.Fatalf("an interrupted update must not block a new one: %v", err)
	}
}

func TestAssessWarnsOnlyForFeedsTheScanDependedOn(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) string { return now.Add(-d).Format(time.RFC3339) }
	day := 24 * time.Hour
	snap := []store.FeedSnap{
		{Name: "kev", FetchedAt: ago(6 * day)},         // stale (limit 3d)
		{Name: "nvd", FetchedAt: ago(2 * day)},         // fresh
		{Name: "osv:Debian", FetchedAt: ago(10 * day)}, // stale, but only matters if Debian was audited
		{Name: "osv:Alpine", FetchedAt: ago(1 * day)},
		{Name: "msrc", FetchedAt: ago(100 * day)}, // stale, only for Windows
		{Name: "exploitdb", FetchedAt: ago(100 * day)},
	}
	got := Assess(snap, now, []string{"Alpine:3.17"}, false, false)
	if len(got) != 1 || got[0].Feed != "kev" || got[0].Problem != "stale" || got[0].AgeDays != 6 {
		t.Fatalf("network+alpine scan: %+v", got)
	}
	got = Assess(snap, now, []string{"Debian:12"}, true, false)
	names := map[string]bool{}
	for _, g := range got {
		names[g.Feed] = true
	}
	if !names["kev"] || !names["osv:Debian"] || !names["msrc"] || names["nvd"] || names["exploitdb"] || len(got) != 3 {
		t.Fatalf("debian+windows scan: %+v", got)
	}
}

func TestAssessReportsMissingData(t *testing.T) {
	got := Assess(nil, time.Now(), []string{"Rocky Linux:8"}, false, false)
	m := map[string]string{}
	for _, g := range got {
		m[g.Feed] = g.Problem
	}
	if m["kev"] != "missing" || m["nvd"] != "missing" || m["osv:Rocky Linux"] != "missing" {
		t.Fatalf("got %+v", got)
	}
}
