# Built-in Linux hardening rules in our own words (#91, 2026-12-11)

**What:** `internal/audit/builtin/linux-hardening.yaml`, 60 declarative rules (G3 format) shipped with Babylon and
loaded with any user rules (`LoadDeclDir` now returns built-in + `~/.babylon/audits`). Original wording throughout; no
CIS or DISA text, titles or numbering. Each rule has a passing, a failing and an "unknown" fixture, run at load time.
- 24 kernel/network settings (`LNX-SYS-*`): ptrace scope, protected links/FIFOs/regular files, unprivileged eBPF,
  BPF JIT hardening, perf_event_paranoid, SysRq, TTY line-discipline autoload, redirects/source routing/rp_filter/
  martians on `all` and `default`, broadcast ICMP, IPv6 router advertisements, redirects, source routing, forwarding.
- 24 effective SSH settings (`LNX-SSH-*`, from `sshd -T`): root login at all, login grace time, sessions per
  connection, log level, banner, TCP/agent/Unix-socket forwarding, GatewayPorts, tunnels, StrictModes, ClientAliveCountMax,
  last-login notice, legacy ciphers/MACs/key exchanges one rule each, DSA host keys, Kerberos passwords.
- 6 login.defs and 6 pwquality settings (`LNX-ACC-*`, `LNX-PWQ-*`).
Rules that the Go baseline already had (SSH-001..007, NET-001, KERN-001/002, ACC-002/003) are not duplicated.

**Collection:** a new fixed command reads 33 kernel settings with `grep -H . /proc/sys/...` (a fixed file list), so it
also works where `sysctl` is not installed: slim Debian images have no procps, and there the existing sysctl-based
rules (NET-001, KERN-002) were "unknown" too. pwquality.conf bare flags (`enforce_for_root`) are now parsed.

**Coverage:** NIST SP 800-53 base controls with at least one check 29 → 37 of 300 (9.7% → 12.3%); new: AC-9, AC-10,
AU-3, AU-4, IA-3, SC-4, SC-10, SI-4. Their catalogue titles were added (titles only).

**Verified** on two lab containers (Ubuntu 22.04 and Debian 12 from `deploy/lab/webdistro`, pwquality installed with
`minlen = 8` and `enforce_for_root`, the audit user allowed `sudo -n sshd -T` only): a credentialed scan with
`--ssh-sudo` ran 54 rules per host, 6 were "unknown" (pwquality keys not set in the file), and every one of the 54
verdicts matched the value read as root inside the container (27 pass, 27 fail on each). The two containers share the
Docker Desktop kernel, so the sysctl half is one kernel seen twice.

**Score:** Compliance 65 → 70 (built and verified on containers; ceiling 75). Not done in #91: a coverage percentage
for PCI DSS and ISO 27001 (no embedded catalogue), and rule areas the collector does not read yet (file permissions
beyond PERM-001/002, auditd, PAM faillock, service enablement).
