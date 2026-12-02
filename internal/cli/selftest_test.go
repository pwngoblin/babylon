package cli

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func fakeTemplates(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	d := filepath.Join(dir, "http", "exposed-panels")
	_ = os.MkdirAll(d, 0o755)
	for _, n := range []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m"} {
		_ = os.WriteFile(filepath.Join(d, n+".yaml"), []byte("id: "+n+"\n"), 0o644)
	}
	return dir
}

func fakeNucleiBin(t *testing.T, body string) {
	t.Helper()
	bin := t.TempDir()
	_ = os.WriteFile(filepath.Join(bin, "nuclei"), []byte("#!/bin/sh\n"+body+"\n"), 0o755)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestNucleiSelfTestDetectsAHungNuclei(t *testing.T) {
	fakeNucleiBin(t, "exec sleep 30")
	start := time.Now()
	detail, ok, ran := nucleiSelfTest(context.Background(), fakeTemplates(t), 2*time.Second)
	if ok || !ran || !strings.Contains(detail, "did not complete") {
		t.Fatalf("a hung nuclei must fail the self-test: %q ok=%v ran=%v", detail, ok, ran)
	}
	if time.Since(start) > 10*time.Second {
		t.Errorf("must give up at the deadline, took %s", time.Since(start))
	}
}

func TestNucleiSelfTestPassesForAHealthyNuclei(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows: fake nuclei is a shell script; the Windows pipeline is verified by hand, see docs/known-issues.md")
	}
	fakeNucleiBin(t, "exit 0")
	if detail, ok, ran := nucleiSelfTest(context.Background(), fakeTemplates(t), 5*time.Second); !ok || !ran {
		t.Fatalf("%q", detail)
	}
}

func TestNucleiSelfTestIsSkippedWithoutTemplates(t *testing.T) {
	fakeNucleiBin(t, "exit 0")
	if detail, ok, ran := nucleiSelfTest(context.Background(), t.TempDir(), time.Second); !ok || ran || !strings.Contains(detail, "update-feeds") {
		t.Fatalf("%q ok=%v ran=%v", detail, ok, ran)
	}
}

func TestHomePermWarnings(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no unix modes")
	}
	home := t.TempDir()
	os.Chmod(home, 0o700)
	os.WriteFile(filepath.Join(home, "babylon.db"), nil, 0o600)
	if w := homePermWarnings(home); len(w) != 0 {
		t.Fatalf("tight home warned: %v", w)
	}
	os.Chmod(home, 0o755)
	os.Chmod(filepath.Join(home, "babylon.db"), 0o644)
	w := strings.Join(homePermWarnings(home), "\n")
	if !strings.Contains(w, "accessible to other users") || !strings.Contains(w, "babylon.db is readable") {
		t.Fatalf("warnings: %q", w)
	}
}

func TestSonicWarningIsRecognised(t *testing.T) {
	bad := "WARNING: sonic/ast only supports (go1.17~1.26 and amd64 CPU) or (go1.20~1.26 and arm64 CPU), but your environment is not suitable and will fallback to encoding/json\n[INF] Nuclei Engine Version: v3.11.1"
	if sonicWarning(bad) == "" {
		t.Error("the sonic warning must be reported")
	}
	if sonicWarning("[INF] Nuclei Engine Version: v3.11.1") != "" {
		t.Error("a clean version line must not be reported")
	}
}
