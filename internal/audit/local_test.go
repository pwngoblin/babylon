package audit

import (
	"context"
	"errors"
	"runtime"
	"testing"
)

func TestLocalRunnerRefusesCommandsOutsideTheAllowlist(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("local mode is unix only")
	}
	for _, cmd := range []string{"rm -rf /tmp/x", "id; id", "echo hi", "sudo -n true", "uname -a; touch /tmp/x"} {
		if _, err := (LocalRunner{}).Run(context.Background(), cmd); !errors.Is(err, ErrCommandNotAllowed) {
			t.Errorf("%q: err = %v, want ErrCommandNotAllowed", cmd, err)
		}
	}
}

func TestLocalRunnerRefusesTheSudoOnlySet(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("local mode is unix only")
	}
	for cmd := range sudoAllowed {
		if allowed[cmd] {
			continue // also in the plain set: allowed without sudo
		}
		if _, err := (LocalRunner{}).Run(context.Background(), cmd); !errors.Is(err, ErrCommandNotAllowed) {
			t.Errorf("sudo-only command %q must not run locally: %v", cmd, err)
		}
	}
}

func TestLocalRunnerRunsAnAllowedCommand(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("local mode is unix only")
	}
	for cmd := range allowed { // pick one that exists everywhere: every collector command is read-only and best-effort
		out, err := (LocalRunner{}).Run(context.Background(), cmd)
		if errors.Is(err, ErrCommandNotAllowed) {
			t.Fatalf("allowed command refused: %q", cmd)
		}
		_ = out
		return // one is enough: the point is that an allowlisted command is executed, not refused
	}
	t.Fatal("empty allowlist")
}
