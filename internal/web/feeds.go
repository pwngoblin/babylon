package web

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"babylon/internal/feeds"
)

const maxFeedLog = 300

// feedRunFunc is feeds.Run; tests replace it.
type feedRunFunc func(ctx context.Context, out io.Writer, o feeds.Options) error

// feedJob runs at most one feed update at a time and keeps its progress lines for the UI.
type feedJob struct {
	mu         sync.Mutex
	state      string // idle | running | done | failed | cancelled
	startedAt  time.Time
	finishedAt time.Time
	errMsg     string
	only       []string
	log        []string
	partial    string
	cancel     context.CancelFunc
	wg         sync.WaitGroup
}

// Write splits progress output into lines (the feeds package writes to an io.Writer).
func (j *feedJob) Write(p []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.partial += string(p)
	for {
		i := strings.IndexByte(j.partial, '\n')
		if i < 0 {
			break
		}
		j.log = append(j.log, strings.TrimRight(j.partial[:i], "\r"))
		j.partial = j.partial[i+1:]
	}
	if n := len(j.log); n > maxFeedLog {
		j.log = append([]string(nil), j.log[n-maxFeedLog:]...)
	}
	return len(p), nil
}

func (j *feedJob) running() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.state == "running"
}

type feedJobOut struct {
	State      string   `json:"state"`
	StartedAt  string   `json:"started_at,omitempty"`
	FinishedAt string   `json:"finished_at,omitempty"`
	Error      string   `json:"error,omitempty"`
	Only       []string `json:"only,omitempty"`
	Log        []string `json:"log"`
	// External is true when the update was started outside this web server (the command line).
	External bool `json:"external,omitempty"`
}

func (j *feedJob) snapshot() feedJobOut {
	j.mu.Lock()
	defer j.mu.Unlock()
	return *j.snapshotLocked()
}

func parseT(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return t
}

func (j *feedJob) snapshotLocked() *feedJobOut {
	o := feedJobOut{State: j.state, Error: j.errMsg, Only: j.only, Log: append([]string{}, j.log...)}
	if o.State == "" {
		o.State = "idle"
	}
	if !j.startedAt.IsZero() {
		o.StartedAt = j.startedAt.UTC().Format(time.RFC3339)
	}
	if !j.finishedAt.IsZero() {
		o.FinishedAt = j.finishedAt.UTC().Format(time.RFC3339)
	}
	return &o
}

func (s *Server) feedsStatus(w http.ResponseWriter, r *http.Request) {
	list, err := feeds.Statuses(r.Context(), s.app.St, time.Now())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if list == nil {
		list = []feeds.Status{}
	}
	writeJSON(w, 200, map[string]any{"feeds": list, "job": s.currentFeedJob(), "available": feeds.All})
}

func (s *Server) feedsUpdate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Only []string `json:"only"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, 400, "invalid request body: "+err.Error())
		return
	}
	known := map[string]bool{}
	for _, f := range feeds.All {
		known[f] = true
	}
	for _, f := range req.Only {
		if !known[f] {
			writeErr(w, 400, "unknown feed "+f)
			return
		}
	}
	if len(req.Only) == 0 {
		writeErr(w, 400, "choose at least one feed")
		return
	}
	j := s.feedJob
	j.mu.Lock()
	if j.state == "running" {
		j.mu.Unlock()
		writeErr(w, 409, "a feed update is already running")
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	prev := *j.snapshotLocked()
	j.state, j.startedAt, j.finishedAt, j.errMsg, j.only, j.log, j.partial, j.cancel = "running", time.Now(), time.Time{}, "", req.Only, nil, "", cancel
	j.mu.Unlock()
	// The job is marked running first, then scans are checked: a scan starting in between sees the job and refuses,
	// so the two can never overlap.
	refuse := func(msg string) {
		cancel()
		j.mu.Lock()
		j.state, j.startedAt, j.finishedAt, j.errMsg, j.only, j.log, j.cancel = prev.State, parseT(prev.StartedAt), parseT(prev.FinishedAt), prev.Error, prev.Only, prev.Log, nil
		j.mu.Unlock()
		writeErr(w, 409, msg)
	}
	if s.externalUpdateRunning() {
		refuse("a feed update is already running (started from the command line)")
		return
	}
	if msg := s.mgr.scansRunning(); msg != "" {
		refuse(msg)
		return
	}
	j.wg.Add(1)

	o := feeds.DefaultOptions(s.app.Home)
	o.Only = req.Only
	go func() {
		defer j.wg.Done()
		defer cancel()
		err := s.feedRun(ctx, j, o)
		j.mu.Lock()
		defer j.mu.Unlock()
		j.finishedAt = time.Now()
		switch {
		case ctx.Err() != nil:
			j.state = "cancelled"
		case err != nil:
			j.state, j.errMsg = "failed", err.Error()
		default:
			j.state = "done"
		}
	}()
	writeJSON(w, 202, j.snapshot())
}

func (s *Server) feedsCancel(w http.ResponseWriter, r *http.Request) {
	j := s.feedJob
	j.mu.Lock()
	c := j.cancel
	run := j.state == "running"
	j.mu.Unlock()
	if !run || c == nil {
		writeErr(w, 409, "no feed update is running")
		return
	}
	c()
	writeJSON(w, 202, j.snapshot())
}

// shutdownFeeds stops a running update and waits for it, so the process never exits mid-write.
func (s *Server) shutdownFeeds() {
	j := s.feedJob
	j.mu.Lock()
	c := j.cancel
	j.mu.Unlock()
	if c != nil {
		c()
	}
	j.wg.Wait()
}

// currentFeedJob is the update to show: this server's own job, or one running or recorded from the command line.
func (s *Server) currentFeedJob() feedJobOut {
	own := s.feedJob.snapshot()
	if own.State == "running" {
		return own
	}
	ext := feeds.ReadUpdate(s.app.Home, time.Now())
	if ext == nil || (own.StartedAt != "" && ext.StartedAt <= own.StartedAt) {
		return own
	}
	return feedJobOut{State: ext.State, StartedAt: ext.StartedAt, FinishedAt: ext.FinishedAt, Error: ext.Error, Only: ext.Only, Log: append([]string{}, ext.Log...), External: true}
}

// externalUpdateRunning reports an update running outside this server (it holds the database write lock too).
func (s *Server) externalUpdateRunning() bool {
	return feeds.ReadUpdate(s.app.Home, time.Now()).Live(time.Now())
}
