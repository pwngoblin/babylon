package audit

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
)

// LocalRunner runs the audit's fixed read-only commands on the machine Babylon itself runs on, so a host can be
// audited without enabling SSH on it. It enforces exactly the allowlist the SSH session does: a command outside the
// collector set is refused, and the sudo-only set is not available at all (a local audit never escalates). There is
// no target: it cannot be pointed at another machine.
type LocalRunner struct{}

// ErrLocalUnsupported is returned where the collector's shell commands cannot run.
var ErrLocalUnsupported = errors.New("audit: local mode is for macOS and Linux hosts")

func (LocalRunner) Run(ctx context.Context, cmd string) (string, error) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return "", ErrLocalUnsupported
	}
	if !allowed[cmd] { // not sudoAllowed: no escalation locally
		return "", ErrCommandNotAllowed
	}
	cctx, cancel := context.WithTimeout(ctx, CmdTimeout)
	defer cancel()
	c := exec.CommandContext(cctx, "/bin/sh", "-c", cmd)
	var out, errb limitBuf
	out.max, errb.max = maxCmdOutput, 1<<16
	c.Stdout, c.Stderr = &out, &errb
	err := c.Run()
	if cctx.Err() != nil && ctx.Err() == nil {
		return out.String(), fmt.Errorf("command timed out after %s", CmdTimeout)
	}
	return out.String(), err
}
