package scan

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"babylon/internal/policy"
	"babylon/internal/store"
)

const scanNoScript = `<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="16379"><state state="open"/><service name="redis" product="Redis key-value store" version="5.0.14"/></port>
<port protocol="tcp" portid="11211"><state state="open"/><service name="memcached"/><script id="memcached-info" output="Process ID: 1"/></port>
</ports></host><runstats><finished time="1" exit="success"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>`

const rescueXML = `<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="16379"><state state="open"/><service name="redis"/><script id="redis-info" output="Redis version: 5.0.14"/></port>
</ports></host><runstats><finished time="1" exit="success"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>`

// fakeNmapWithRescue answers a -sn sweep, a normal scan (script output missing for redis) and a rescue call
// (recognised by its --script list being exactly redis-info).
func fakeNmapWithRescue(t *testing.T, rescueWorks bool) (logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "calls.log")
	sweep, _ := filepath.Abs("../../testdata/nmap/sweep.xml")
	os.WriteFile(filepath.Join(dir, "scan.xml"), []byte(scanNoScript), 0o600)
	os.WriteFile(filepath.Join(dir, "rescue.xml"), []byte(rescueXML), 0o600)
	empty := `<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports><port protocol="tcp" portid="16379"><state state="open"/><service name="redis"/></port></ports></host><runstats><finished time="1" exit="success"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>`
	os.WriteFile(filepath.Join(dir, "rescue-empty.xml"), []byte(empty), 0o600)
	rescueFile := "rescue.xml"
	if !rescueWorks {
		rescueFile = "rescue-empty.xml"
	}
	script := `#!/bin/sh
echo "$@" >> "` + logPath + `"
out=""; sweep=0; rescue=0; prev=""
for a in "$@"; do
  [ "$a" = "-sn" ] && sweep=1
  [ "$prev" = "--script" ] && [ "$a" = "redis-info" ] && rescue=1
  prev="$a"
done
while [ $# -gt 0 ]; do [ "$1" = "-oX" ] && out="$2"; shift; done
if [ $sweep = 1 ]; then cp "` + sweep + `" "$out"
elif [ $rescue = 1 ]; then cp "` + filepath.Join(dir, rescueFile) + `" "$out"
else cp "` + filepath.Join(dir, "scan.xml") + `" "$out"; fi
`
	if err := os.WriteFile(filepath.Join(dir, "nmap"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

func TestMissingScriptOutputIsRetriedOnceAndRecovered(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows: fake nmap is a shell script; see docs/known-issues.md")
	}
	log := fakeNmapWithRescue(t, true)
	st, id, res := setup(t, policy.TemplateBasic)
	sum := run(t, st, id, res)
	if sum.Status != store.ScanCompleted {
		t.Fatalf("sum=%+v", sum)
	}
	calls := strings.Split(strings.TrimSpace(readFile(t, log)), "\n")
	if len(calls) != 3 { // sweep, scan, one rescue (memcached already had its output; nothing else is missing)
		t.Fatalf("calls = %d:\n%s", len(calls), strings.Join(calls, "\n"))
	}
	if r := calls[2]; !strings.Contains(r, "-p 16379") || !strings.Contains(r, "--script redis-info") || !strings.HasSuffix(r, " 10.0.0.5") || strings.Contains(r, "memcached") {
		t.Errorf("rescue call: %s", r)
	}
	a, _ := st.AssetID(context.Background(), "10.0.0.5")
	kb, _ := st.KB(context.Background(), id, a)
	if got := string(kb[store.ScriptKey(16379, "tcp", "redis-info")]); !strings.Contains(got, "Redis version") {
		t.Fatalf("recovered output not stored: %q (kb keys %d)", got, len(kb))
	}
	// the service identification of the first scan is not overwritten by the rescue (it had a product and version)
	rows, _ := st.ListServices(context.Background(), id)
	found := false
	for _, r := range rows {
		if r.Port == 16379 {
			found = true
			if r.Product != "Redis key-value store" || r.Version != "5.0.14" {
				t.Errorf("rescue overwrote service identification: %+v", r)
			}
		}
	}
	if !found {
		t.Fatal("redis service missing")
	}
	runs, _ := st.ListCheckRuns(context.Background(), id)
	var note string
	for _, c := range runs {
		if c.CheckID == "nse-rescue" {
			note = c.Reason
		}
	}
	if !strings.Contains(note, "recovered redis-info on 16379") {
		t.Errorf("the retry must be visible in coverage: %q", note)
	}
}

func TestRescueThatFindsNothingIsReportedAndDoesNotFailTheScan(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows: fake nmap is a shell script; see docs/known-issues.md")
	}
	fakeNmapWithRescue(t, false)
	st, id, res := setup(t, policy.TemplateBasic)
	if sum := run(t, st, id, res); sum.Status != store.ScanCompleted {
		t.Fatalf("sum=%+v", sum)
	}
	runs, _ := st.ListCheckRuns(context.Background(), id)
	for _, c := range runs {
		if c.CheckID == "nse-rescue" && strings.Contains(c.Reason, "returned nothing either") {
			return
		}
	}
	t.Fatalf("an empty retry must say so: %+v", runs)
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Found on the Vulhub Samba 4.6.3 baseline: the first scan lost the SMB host scripts and Nmap's service probe said
// only "3.X - 4.X", so CVE-2017-7494 could not be matched. The rescue pass recovers smb-os-discovery, and Samba's own
// version from it must reach the stored service (the one correction the rescue makes to the first identification).
func TestRescuedSMBOSDiscoveryPinsTheSambaVersion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows: fake nmap is a shell script; see docs/known-issues.md")
	}
	dir := t.TempDir()
	sweep, _ := filepath.Abs("../../testdata/nmap/sweep.xml")
	first := `<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="445"><state state="open"/><service name="netbios-ssn" product="Samba smbd" version="3.X - 4.X"><cpe>cpe:/a:samba:samba</cpe></service></port>
</ports></host><runstats><finished time="1" exit="success"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>`
	rescue := `<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="445"><state state="open"/><service name="netbios-ssn" product="Samba smbd" version="3.X - 4.X"/></port>
</ports><hostscript><script id="smb-os-discovery" output="&#xa;  OS: Windows 6.1 (Samba 4.6.3)&#xa;  Computer name: lab"/></hostscript></host>
<runstats><finished time="1" exit="success"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>`
	os.WriteFile(filepath.Join(dir, "scan.xml"), []byte(first), 0o600)
	os.WriteFile(filepath.Join(dir, "rescue.xml"), []byte(rescue), 0o600)
	script := `#!/bin/sh
out=""; sweep=0; rescue=0
for a in "$@"; do
  [ "$a" = "-sn" ] && sweep=1
  case "$a" in *smb-os-discovery*) [ "$prevs" = "--script" ] && rescue=1 ;; esac
  prevs="$a"
done
while [ $# -gt 0 ]; do [ "$1" = "-oX" ] && out="$2"; shift; done
if [ $sweep = 1 ]; then cp "` + sweep + `" "$out"
elif [ $rescue = 1 ]; then cp "` + filepath.Join(dir, "rescue.xml") + `" "$out"
else cp "` + filepath.Join(dir, "scan.xml") + `" "$out"; fi
`
	if err := os.WriteFile(filepath.Join(dir, "nmap"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	st, id, res := setup(t, policy.TemplateBasic)
	if sum := run(t, st, id, res); sum.Status != store.ScanCompleted {
		t.Fatalf("sum=%+v", sum)
	}
	rows, _ := st.ListServices(context.Background(), id)
	for _, r := range rows {
		if r.Port == 445 {
			var cpes string
			st.DB.QueryRow(`SELECT cpes FROM service WHERE scan_id=? AND port=445`, id).Scan(&cpes)
			if r.Version != "4.6.3" || !strings.Contains(cpes, "cpe:/a:samba:samba:4.6.3") {
				t.Fatalf("Samba version not pinned from the rescued smb-os-discovery: %+v cpes %s", r, cpes)
			}
			return
		}
	}
	t.Fatal("samba service missing")
}
