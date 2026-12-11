// Package play is the behaviour of faketool's stand-ins for external tools (nmap, nuclei), kept free of the testing
// package so the stand-in binary stays small and starts in milliseconds.
package play

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// SpecSuffix names the spec file next to an installed stand-in: <tool>.faketool.json.
const SpecSuffix = ".faketool.json"

// Spec says what the stand-in does. Paths are absolute.
type Spec struct {
	Log string `json:"log,omitempty"` // every call appends its arguments, space-joined, as one line

	// Nmap: the XML written to the -oX file.
	Fail        string `json:"fail,omitempty"`         // every call prints this to stderr and exits 1
	Sweep       string `json:"sweep,omitempty"`        // fixture for a -sn sweep
	Scan        string `json:"scan,omitempty"`         // fixture for any other call
	RescueIf    string `json:"rescue_if,omitempty"`    // a call whose --script value contains this is a rescue call...
	RescueIs    string `json:"rescue_is,omitempty"`    // ...or whose --script value is exactly this...
	Rescue      string `json:"rescue,omitempty"`       // ...and gets this fixture
	Probe       bool   `json:"probe,omitempty"`        // calls with "--top-ports 30" are the firewall probe...
	ProbeFile   string `json:"probe_file,omitempty"`   // ...and get this fixture ("" = the probe fails)
	EmptyFirst  int    `json:"empty_first,omitempty"`  // the first N non-sweep calls finish at once with no host
	GenerateFor bool   `json:"generate_for,omitempty"` // answer for the IPv4 targets given: sweep up, three services each

	// Nuclei: results printed to stdout.
	Results  string `json:"results,omitempty"`   // a JSONL fixture
	LogDir   string `json:"log_dir,omitempty"`   // the -t and -l files of each call are copied here
	HangIf   string `json:"hang_if,omitempty"`   // the -t list contains this ("*" = always): never return
	SleepSec int    `json:"sleep_sec,omitempty"` // sleep this long before anything else (a hung tool)
	Exit     int    `json:"exit,omitempty"`
}

// Run plays tool with the given spec and arguments and returns the exit code.
func Run(tool string, s Spec, args []string) int {
	if s.Log != "" {
		f, err := os.OpenFile(s.Log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err == nil {
			fmt.Fprintln(f, strings.Join(args, " "))
			f.Close()
		}
	}
	if s.SleepSec > 0 {
		time.Sleep(time.Duration(s.SleepSec) * time.Second)
	}
	if s.Fail != "" {
		fmt.Fprintln(os.Stderr, s.Fail)
		return 1
	}
	var err error
	switch tool {
	case "nmap":
		err = nmap(s, args)
	case "nuclei":
		err = nuclei(s, args)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "faketool:", err)
		return 1
	}
	return s.Exit
}

func after(args []string, flag string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag {
			return args[i+1]
		}
	}
	return ""
}

func has(args []string, a string) bool {
	for _, x := range args {
		if x == a {
			return true
		}
	}
	return false
}

func nmap(s Spec, args []string) error {
	out := after(args, "-oX")
	if out == "" {
		return nil
	}
	sweep := has(args, "-sn")
	switch {
	case s.GenerateFor:
		return os.WriteFile(out, []byte(generated(args, sweep)), 0o600)
	case sweep:
		return copyFile(s.Sweep, out)
	case s.Probe && after(args, "--top-ports") == "30":
		if s.ProbeFile == "" {
			return fmt.Errorf("probe failed")
		}
		return copyFile(s.ProbeFile, out)
	case s.RescueIf != "" && strings.Contains(after(args, "--script"), s.RescueIf),
		s.RescueIs != "" && after(args, "--script") == s.RescueIs:
		return copyFile(s.Rescue, out)
	case s.EmptyFirst > 0 && portScans(s.Log) <= s.EmptyFirst:
		return os.WriteFile(out, []byte(`<?xml version="1.0"?><nmaprun scanner="nmap"><runstats><finished exit="success"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>`), 0o600)
	}
	return copyFile(s.Scan, out)
}

// portScans counts the logged calls that were not -sn sweeps (the current call is already logged).
func portScans(log string) int {
	f, err := os.Open(log)
	if err != nil {
		return 0
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if !strings.HasPrefix(sc.Text(), "-sn") {
			n++
		}
	}
	return n
}

func generated(args []string, sweep bool) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?><nmaprun scanner="nmap">` + "\n")
	for _, a := range args {
		if !ipv4(a) {
			continue
		}
		if sweep {
			fmt.Fprintf(&b, `<host><status state="up" reason="echo-reply"/><address addr="%s" addrtype="ipv4"/></host>`+"\n", a)
			continue
		}
		fmt.Fprintf(&b, `<host><status state="up" reason="syn-ack"/><address addr="%s" addrtype="ipv4"/><ports>`+"\n", a)
		b.WriteString(`<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.4p1"/></port>` + "\n")
		b.WriteString(`<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.18.0"/></port>` + "\n")
		b.WriteString(`<port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.18.0"/></port>` + "\n")
		b.WriteString("</ports></host>\n")
	}
	b.WriteString(`<runstats><finished time="1" exit="success"/></runstats></nmaprun>` + "\n")
	return b.String()
}

func ipv4(a string) bool {
	parts := strings.Split(a, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 3 || strings.Trim(p, "0123456789") != "" {
			return false
		}
	}
	return true
}

func nuclei(s Spec, args []string) error {
	tpl := after(args, "-t")
	raw, _ := os.ReadFile(tpl)
	list := []byte(filepath.ToSlash(string(raw))) // template paths use \ on Windows
	if s.LogDir != "" {
		n := os.Getpid()
		if err := copyFile(tpl, filepath.Join(s.LogDir, fmt.Sprintf("templates-%d.txt", n))); err != nil {
			return err
		}
		if err := copyFile(after(args, "-l"), filepath.Join(s.LogDir, fmt.Sprintf("targets-%d.txt", n))); err != nil {
			return err
		}
	}
	if s.HangIf == "*" || (s.HangIf != "" && strings.Contains(string(list), s.HangIf)) {
		time.Sleep(30 * time.Second) // killed by the caller's deadline, like the "exec sleep 30" scripts it replaces
	}
	if s.Results == "" {
		return nil
	}
	want := `"template-id":"CVE-2021-30047"`
	if strings.Contains(string(list), "/detect/") {
		want = `"template-id":"nginx-version"`
	}
	data, err := os.ReadFile(s.Results)
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.Contains(line, want) {
			fmt.Println(line)
			break
		}
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
