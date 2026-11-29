package feeds

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Every update, whether started from the command line or the web UI, writes <home>/feed-update.json while it
// runs. The web UI reads it so an update started elsewhere is visible, and a second update refuses to start
// while a live one exists (two long database writes would fight over the lock).

const statusFileName = "feed-update.json"

// liveWindow is how recent the last write must be for an update to count as running. The heartbeat writes
// every 15 s, so a process that died stops refreshing the file and is reported as interrupted.
var liveWindow = 60 * time.Second

const maxTrackedLines = 80

// Update is the persisted progress of one update run.
type Update struct {
	PID        int      `json:"pid"`
	State      string   `json:"state"` // running | done | failed
	StartedAt  string   `json:"started_at"`
	UpdatedAt  string   `json:"updated_at"`
	FinishedAt string   `json:"finished_at,omitempty"`
	Only       []string `json:"only"`
	Error      string   `json:"error,omitempty"`
	Log        []string `json:"log"`
}

// Live reports whether the update is running right now (not merely recorded as running by a process that died).
func (u *Update) Live(now time.Time) bool {
	if u == nil || u.State != "running" {
		return false
	}
	t, err := time.Parse(time.RFC3339, u.UpdatedAt)
	return err == nil && now.Sub(t) < liveWindow
}

// ReadUpdate returns the recorded update under home, or nil when there is none. A recorded "running" update
// whose process stopped writing is returned with State "interrupted".
func ReadUpdate(home string, now time.Time) *Update {
	b, err := os.ReadFile(filepath.Join(home, statusFileName))
	if err != nil {
		return nil
	}
	var u Update
	if json.Unmarshal(b, &u) != nil {
		return nil
	}
	if u.State == "running" && !u.Live(now) {
		u.State = "interrupted"
	}
	return &u
}

type tracker struct {
	mu      sync.Mutex
	next    io.Writer
	path    string
	u       Update
	partial string
	lastW   time.Time
}

// beginTracking refuses when another update is live, otherwise starts recording and returns the writer to use.
func beginTracking(home string, next io.Writer, only []string) (*tracker, error) {
	if cur := ReadUpdate(home, time.Now()); cur.Live(time.Now()) && cur.PID != os.Getpid() {
		return nil, fmt.Errorf("another feed update is already running (pid %d, started %s); wait for it to finish", cur.PID, cur.StartedAt)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	t := &tracker{next: next, path: filepath.Join(home, statusFileName),
		u: Update{PID: os.Getpid(), State: "running", StartedAt: now, UpdatedAt: now, Only: only, Log: []string{}}}
	t.flushLocked()
	return t, nil
}

func (t *tracker) Write(p []byte) (int, error) {
	n, err := t.next.Write(p)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.partial += string(p)
	for {
		i := strings.IndexByte(t.partial, '\n')
		if i < 0 {
			break
		}
		t.u.Log = append(t.u.Log, strings.TrimRight(t.partial[:i], "\r"))
		t.partial = t.partial[i+1:]
	}
	if len(t.u.Log) > maxTrackedLines {
		t.u.Log = append([]string(nil), t.u.Log[len(t.u.Log)-maxTrackedLines:]...)
	}
	if time.Since(t.lastW) >= time.Second {
		t.flushLocked()
	}
	return n, err
}

func (t *tracker) finish(runErr error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.u.State = "done"
	if runErr != nil {
		t.u.State, t.u.Error = "failed", runErr.Error()
	}
	t.u.FinishedAt = time.Now().UTC().Format(time.RFC3339)
	t.flushLocked()
}

func (t *tracker) flushLocked() {
	t.lastW = time.Now()
	t.u.UpdatedAt = t.lastW.UTC().Format(time.RFC3339)
	b, err := json.Marshal(t.u)
	if err != nil {
		return
	}
	tmp := t.path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, t.path)
	}
}
