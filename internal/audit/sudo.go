package audit

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"
)

// Opt-in privilege elevation (plan G6). Some read-only facts (sshd -T, firewall rules, socket owners)
// need root. With --ssh-sudo the collector may run the fixed commands below through `sudo -n`
// (never prompts, so a password-protected sudo simply fails and the plain command is used instead).
// Nothing else is ever prefixed: the set is a closed table, not a rule, so no input can reach sudo.

const sudoPrefix = "sudo -n "

// sudoForms maps a collector command to its elevated form.
var sudoForms = map[string]string{
	cmdSSHDT:    sudoPrefix + "sshd -T 2>/dev/null || " + sudoPrefix + "/usr/sbin/sshd -T 2>/dev/null",
	cmdUFW:      sudoPrefix + "ufw status 2>/dev/null",
	cmdIPTables: sudoPrefix + "iptables -S 2>/dev/null",
	cmdNft:      sudoPrefix + "nft list ruleset 2>/dev/null",
	cmdSS:       sudoPrefix + "ss -tulpn 2>/dev/null",
}

// sudoAllowed is the set of elevated command strings a Session will run.
var sudoAllowed = func() map[string]bool {
	m := map[string]bool{}
	for _, v := range sudoForms {
		m[v] = true
	}
	return m
}()

// SudoCommands exposes the elevated commands for tests and documentation.
func SudoCommands() []string {
	out := make([]string, 0, len(sudoForms))
	for _, v := range sudoForms {
		out = append(out, v)
	}
	return out
}

// SudoRunner wraps a Runner: for a command in sudoForms it tries the elevated form first and falls
// back to the plain command when sudo produced nothing (not permitted, needs a password, no sudo).
type SudoRunner struct {
	Inner Runner
	// Elevated counts commands whose sudo form produced output, so the report can say it worked.
	Elevated int
}

func (s *SudoRunner) Run(ctx context.Context, cmd string) (string, error) {
	if form, ok := sudoForms[cmd]; ok {
		out, err := s.Inner.Run(ctx, form)
		if err == nil && strings.TrimSpace(out) != "" {
			s.Elevated++
			return out, nil
		}
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
	}
	return s.Inner.Run(ctx, cmd)
}

// Stream passes image streams straight to the inner runner: they never use sudo.
func (s *SudoRunner) Stream(ctx context.Context, cmd string, limit int64, timeout time.Duration, fn func(io.Reader) error) error {
	st, ok := s.Inner.(Streamer)
	if !ok {
		return errors.New("audit: this connection cannot stream")
	}
	return st.Stream(ctx, cmd, limit, timeout, fn)
}
