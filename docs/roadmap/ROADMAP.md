# Roadmap

What is built is in [STATUS.md](STATUS.md) (dated detail in [STATUS-LOG.md](STATUS-LOG.md)). The plan for closing the gap to Nessus (tracks, order, architecture) is in [PLAN.md](PLAN.md). This file is what to build next, in order. No dates: pick from the top.

Rule for every item: non-destructive by default, opt-in flags for anything intrusive, tests with a mock target, no Greenbone/Tenable content.

## Next

1. **Keep growing the check packs** (101 checks: 47 Go, 54 pack; the first 100 target is met). Infrastructure services only; each with fixtures. Real-software verification of the pack checks is the bigger gap than count.
2. **Active Directory.** True anonymous (null) SMB sessions (the SMB library only supports guest logins), LDAP signing and AD hardening need credentials. (SMB guest access and share listing are built.)
3. **More integrations.** Email, SARIF export, Jira/GitHub issues; `.nessus` import (export and webhook are built).
4. **Credentialed breadth** (plan track T4): collect device configs over SSH, Juniper/Fortinet/Palo Alto rule sets (a Cisco IOS file audit is built), per-engine database credentials, Oracle. (PostgreSQL, MySQL/MariaDB, MongoDB and SQL Server audits are built.)
5. **Proof and scale** (plan track T5): real-host matrix (Windows, Rocky, macOS over SSH, home LAN) and engine-level scale. (The synthetic 5,000-host store/report test is built.)
6. **Distro-aware banner matching.** Fewer tentative guesses on backported banners without credentials.
7. **Device identification.** Name the device (router, camera, NAS) from service and banner evidence, and use it to gate checks. UPnP/ONVIF/RTSP checks only as read-only infrastructure probes. (The plain-language home mode is dropped.)
8. **More native checks.** IKE aggressive mode, RabbitMQ/AMQP, Cassandra, DNS zone transfer, printers (JetDirect/IPP).
9. **macOS audit: Homebrew packages.** Match installed Homebrew formulae against advisory data (no OSV ecosystem exists; needs a CPE-style match with a confidence tier).
10. ~~Feed health and database backup~~ built: `doctor` and scans warn on stale feeds, each scan records feed versions, `babylon backup` / `restore` (see STATUS-LOG).
11. **Faster scans.** Only run `ssl-*` scripts where TLS is plausible (they hang about 30 s on non-TLS ports today); smarter template selection.
12. **Containers and lockfiles on audited hosts.** Trivy-style matching on images and `package-lock`/`go.sum`/`requirements.txt` found over SSH.

## Later
- Windows CI: fix the shell-script test fakes, the 30 s process-group kill and the pin-file permission check (docs/known-issues.md).
- Re-measure the 6 Nuclei-dependent lab expectations and TFTP on a machine where Nuclei does not stall.
- Run on Windows and Linux for real. Windows (binary and WinRM audit) has never been executed; RHEL-family audits, the UDP stage and the native probes are unit/mock-tested only.

## Not planned (decided)
- Web-app scanning (DAST): lives in another project.
- Exploitation, brute forcing by default, denial-of-service checks, any use of Greenbone or Tenable content.
- Dropped for now: remote agents, parser fuzzing, better service identification (beyond the lab-driven fixes).
- Restored and built after this list was written: scale proof (synthetic harness), per-control compliance report.
- Credentials in the web UI: refused on purpose (secrets in a browser session). Credentials stay env-var per scan, never stored (decided 2026-11-29, see WORK-PLAN.md).
- Python/Lua or any external plugin code: excluded; extension is YAML-only.
- Plain-language home-network mode: dropped (not a Nessus feature). Device identification stays, as Nessus does OS/device fingerprinting.
