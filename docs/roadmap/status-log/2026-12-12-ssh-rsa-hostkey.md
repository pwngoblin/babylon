# 2026-12-12 — Short RSA host keys on current OpenSSH (found by live proof)

**What went wrong:** #181's "SSH Host Key Shorter Than 2048 Bits" reads Nmap's `ssh-hostkey`, and was unit-tested on
Nmap output. A live lab service (OpenSSH 9.7, only a 1024-bit RSA key, `ssh-short-hostkey` on 12223) gave no
finding: `ssh-hostkey` printed nothing. Its `ssh2.fetch_host_key` offers the host-key algorithm `ssh-rsa` and gives up
when the server does not list it; OpenSSH 8.8+ lists RSA keys only as `rsa-sha2-256`/`rsa-sha2-512`. So on every
current OpenSSH the RSA key was never read (old key files often survive upgrades, so this is a real gap).

**Fix:** new probe-level check `ssh-rsa-hostkey-probe` (`--allow-active`): for SSH ports where `ssh-hostkey` listed no
RSA key, one handshake with golang.org/x/crypto/ssh offering rsa-sha2-512/rsa-sha2-256/ssh-rsa, stopped in the
host-key callback, so no authentication or user name is ever tried. It reports the same finding text as `ssh-keys`;
where Nmap did read an RSA key, the probe does not run, so there is never a duplicate.

**Evidence:**
- Unit tests with an in-process x/crypto/ssh server: 1024-bit key reported, 3072 not, zero authentication attempts;
  skipped where ssh-hostkey listed an RSA key.
- Live: scan of 12222 (OpenSSH 8.4, 3072-bit RSA) and 12223 (OpenSSH 9.7, 1024-bit RSA) with `--allow-active`:
  finding on 12223 only. sshd's log shows the probe's connection closed `[preauth]`.
- Manifest: `ssh-short-hostkey` (needs allow-active); lab service and port 12223 added.

Progress scores: unchanged.
