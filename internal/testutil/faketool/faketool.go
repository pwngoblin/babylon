// Package faketool puts stand-ins for external tools (nmap, nuclei) on PATH in tests, on every OS (#55).
//
// The stand-in is a small Go program (cmd/faketool), built once per test process and linked or copied into a temporary
// directory under the tool's name ("nmap", "nmap.exe" on Windows), with a JSON spec next to it saying what to do.
// It replaces #!/bin/sh scripts, which do not run on Windows. It is not the test binary itself: a race-instrumented
// test binary takes about a second to start, longer than the tight deadlines some tests give the tool.
package faketool

import (
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"babylon/internal/testutil/faketool/play"
)

// Spec says what the stand-in does (see play.Spec).
type Spec = play.Spec

var (
	buildOnce sync.Once
	built     string
	buildErr  error
)

// binary builds cmd/faketool once per test process.
func binary() (string, error) {
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "faketool-")
		if err != nil {
			buildErr = err
			return
		}
		built = filepath.Join(dir, "faketool")
		if runtime.GOOS == "windows" {
			built += ".exe"
		}
		gobin := "go"
		if p := filepath.Join(runtime.GOROOT(), "bin", "go"); fileExists(p) || fileExists(p+".exe") {
			gobin = p
		}
		out, err := exec.Command(gobin, "build", "-o", built, "babylon/internal/testutil/faketool/cmd/faketool").CombinedOutput()
		if err != nil {
			buildErr = &buildError{err, string(out)}
		}
	})
	return built, buildErr
}

type buildError struct {
	err error
	out string
}

func (e *buildError) Error() string { return "building faketool: " + e.err.Error() + ": " + e.out }

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// Install puts a stand-in for tool on PATH for the rest of the test.
func Install(t testing.TB, tool string, s Spec) {
	t.Helper()
	bin, err := binary()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	dst := filepath.Join(dir, tool)
	if runtime.GOOS == "windows" {
		dst += ".exe"
	}
	if err := os.Link(bin, dst); err != nil {
		if err := copyFile(bin, dst); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := json.Marshal(s)
	if err := os.WriteFile(filepath.Join(dir, tool+play.SpecSuffix), b, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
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
