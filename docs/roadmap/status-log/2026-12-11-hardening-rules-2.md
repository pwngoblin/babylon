# Built-in hardening rules, part 2: services, mounts, PAM (#91, 2026-12-11)

**What:** `internal/audit/builtin/linux-services.yaml`, 31 more declarative rules in original wording (no CIS/DISA text
or numbering), each with pass, fail and unknown fixtures:
- 20 `LNX-SVC-*` from the systemd unit list: 18 services a server rarely needs (Avahi, CUPS, rpcbind service and
  socket, NFS, Samba, NetBIOS, SNMP, LDAP, IMAP/POP3, Squid, rsync daemon, autofs, Bluetooth, DHCP server, named,
  bind9, the systemd debug shell), plus auditd enabled and AppArmor enabled (Debian/Ubuntu only). The Go rule SVC-002
  keeps the cleartext legacy services (telnet, rsh, tftp, vsftpd, xinetd); none is repeated.
- 7 `LNX-MNT-*` mount options: /dev/shm nodev, nosuid, noexec; /tmp noexec (FS-001 has nodev/nosuid); /var/tmp
  nodev, nosuid; /home nodev. A path that is not a separate mount is "unknown", not a failure.
- 4 `LNX-PAM-*`: pam_faillock in the stack (lockout), nullok on pam_unix, pam_pwquality in the stack (otherwise
  pwquality.conf does nothing), pam_pwhistory.

**Engine:** three new declarative sources: `unit` ("enabled"/"disabled" from the unit list the collector already
read), `mount` (options from /proc/mounts, already read) and `pam` (module -> arguments). PAM needed one new fixed
command, `cat` of /etc/pam.d/common-auth, common-password, system-auth and password-auth (world-readable files).

**Coverage:** NIST base controls with a check 37 → 39 of 300 (MP-7, AC-18 new; titles only added).

**Verified**
- Ubuntu 22.04 and Debian 12 lab containers (no systemd): the 7 PAM and /dev/shm rules ran and all 7 verdicts
  matched the files read as root (faillock missing, nullok present, pwhistory missing → 3 fails; pwquality and the
  three /dev/shm options pass). The unit rules were "unknown" (no systemctl), and /tmp, /var/tmp, /home are not
  separate mounts there: unknown, with that reason.
- New lab host `deploy/lab/systemd` (Ubuntu 22.04 with systemd as PID 1; avahi, rpcbind and auditd enabled): all
  20 unit rules ran and matched `systemctl list-unit-files --state=enabled` (20/20): avahi, rpcbind service and
  socket, and AppArmor-not-enabled fail; auditd passes.

**Score:** Compliance 70 → 72 (more depth, container-verified; ceiling 75 without real hosts).
