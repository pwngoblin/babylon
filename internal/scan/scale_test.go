package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"babylon/internal/policy"
	"babylon/internal/store"
)

// fakeScaleNmap puts an `nmap` on PATH that answers for whatever IPv4 addresses it is given: a -sn sweep reports them
// up, a scan reports three open services each. It lets the real orchestrator, pipeline, XML parser and store run at
// size without a network.
func fakeScaleNmap(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	script := `#!/bin/sh
out=""; sweep=0; targets=""
while [ $# -gt 0 ]; do
  case "$1" in
    -oX) out="$2"; shift ;;
    -sn) sweep=1 ;;
    [0-9]*.[0-9]*.[0-9]*.[0-9]*) targets="$targets $1" ;;
  esac
  shift
done
{
echo '<?xml version="1.0"?><nmaprun scanner="nmap">'
for ip in $targets; do
  if [ $sweep = 1 ]; then
    echo "<host><status state=\"up\" reason=\"echo-reply\"/><address addr=\"$ip\" addrtype=\"ipv4\"/></host>"
  else
    echo "<host><status state=\"up\" reason=\"syn-ack\"/><address addr=\"$ip\" addrtype=\"ipv4\"/><ports>"
    echo '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.4p1"/></port>'
    echo '<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.18.0"/></port>'
    echo '<port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.18.0"/></port>'
    echo '</ports></host>'
  fi
done
echo '<runstats><finished time="1" exit="success"/></runstats></nmaprun>'
} > "$out"
`
	if err := os.WriteFile(filepath.Join(dir, "nmap"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// TestScaleEnginePipeline runs the real orchestrator and nmap stages over many hosts with a fake nmap, and logs wall
// time, peak heap and database size. It answers: what breaks first when a scan is large (job table, writer batching,
// memory)? Sizes: BABYLON_SCALE_ENGINE_HOSTS (comma-free single number) overrides the default 500; the plan's target is
// 5000. Skipped with -short and on Windows (shell fake).
func TestScaleEnginePipeline(t *testing.T) {
	if testing.Short() || runtime.GOOS == "windows" {
		t.Skip("scale test (not -short, not Windows)")
	}
	hosts := 500
	if v, err := strconv.Atoi(os.Getenv("BABYLON_SCALE_ENGINE_HOSTS")); err == nil && v > 0 {
		hosts = v
	}
	fakeScaleNmap(t)
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "s.db")
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(db)
	defer st.Close()
	res, err := policy.Resolve(policy.TemplateBasic, policy.Flags{})
	if err != nil {
		t.Fatal(err)
	}
	targets := make([]string, hosts)
	for i := range targets {
		targets[i] = fmt.Sprintf("10.%d.%d.%d", 1+i/65536, (i/256)%256, i%256)
	}
	id, err := st.CreateScan(context.Background(), "scale", policy.TemplateBasic, targets, map[string]any{})
	if err != nil {
		t.Fatal(err)
	}

	var peak uint64
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		var ms runtime.MemStats
		for {
			runtime.ReadMemStats(&ms)
			if ms.HeapAlloc > peak {
				peak = ms.HeapAlloc
			}
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	}()
	began := time.Now()
	sum := run(t, st, id, res)
	elapsed := time.Since(began)
	close(stop)
	<-done

	if sum.Status != store.ScanCompleted {
		t.Fatalf("scan did not complete: %+v", sum)
	}
	live, _ := st.LiveHosts(context.Background(), id)
	rows, _ := st.ListServices(context.Background(), id)
	if len(live) != hosts || len(rows) != hosts*3 {
		t.Fatalf("hosts up = %d (want %d), services = %d (want %d)", len(live), hosts, len(rows), hosts*3)
	}
	_ = st.W // flush happens in Close; the size below is the file after the run
	var size int64
	for _, suffix := range []string{"", "-wal"} {
		if fi, err := os.Stat(dbPath + suffix); err == nil {
			size += fi.Size()
		}
	}
	t.Logf("SCALE hosts=%d services=%d wall=%v peak_heap=%.0fMB db=%.1fMB jobs=%v", hosts, len(rows), elapsed.Round(time.Millisecond), float64(peak)/1e6, float64(size)/1e6, sum.Counts)
}
