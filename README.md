# Babylon

A free vulnerability scanner for your own network. Latest release: [v0.1.1](https://github.com/pwngoblin/babylon/releases/latest) (binaries for macOS, Linux and Windows, with checksums, SBOM and signature). Think Nessus, but open source, runs on your laptop, and keeps everything local.

<!-- progress:start -->
**Progress toward a Nessus-class scanner: 69%**  
`█████████████░░░░░░░` 69%  
Our own weighted estimate, capped by what is measured; see [how it is scored](docs/roadmap/PROGRESS.md).
<!-- progress:end -->

Point it at IPs or a subnet. It finds hosts, open ports and software versions, looks up known vulnerabilities, and gives you a report that says what to fix first.

## Install

Download a binary from the releases page, or build from source. You need Go 1.27+, [nmap](https://nmap.org) and [nuclei](https://github.com/projectdiscovery/nuclei). `trivy` is optional.

```
git clone https://github.com/pwngoblin/babylon
cd babylon
go build -o babylon ./cmd/babylon
./babylon doctor          # checks your tools
./babylon update-feeds    # downloads vulnerability data (first run is slow, ~30 min; a free NVD_API_KEY makes it much faster)
./babylon update-feeds --status   # what is indexed and how old it is
./babylon config set-nvd-key     # optional: save your free NVD API key locally (hidden prompt) for a much faster NVD sync
```

## Use

**No command line needed for scanning:** run `./babylon serve`, open the link it prints, and start, watch, compare and export scans from the browser. It only listens on your own machine. (Credentialed SSH scans are still CLI-only for now.)

Or use the CLI:

```
./babylon scan 192.168.1.0/24                 # scan a network
./babylon scan 10.0.0.5 --timing fast-lan     # quicker, for local networks
./babylon scan 10.0.0.5 --deep                # run every safe check (finds more, much slower)
./babylon scan 10.0.0.5 --assume-up           # host drops pings (default Windows firewall): skip discovery, port-scan it directly (max 256 addresses)
./babylon scan 10.0.0.0/24 -t full_unauth --allow-active --scan-fragile-devices   # also probe hosts identified as printers or OT/ICS (skipped by default, like Nessus)
./babylon serve                               # web UI (open the link it prints)
./babylon scans list                          # past scans
./babylon scans export 3 --format html -o report.html    # also: md, json, csv, pdf
```

Understand a result and keep your data:

```
./babylon scans explain 3 --finding 42        # how it was found, how sure, what would settle any doubt
./babylon scans explain 3 --host 10.0.0.5     # what ran on a host, and why other checks did not
./babylon backup ~/babylon-backup.tar.gz      # database, host pins, scope, notify config, check packs
./babylon restore ~/babylon-backup.tar.gz     # into an empty data directory (never overwrites)
```

Audit **this machine** (macOS or Linux) without turning on SSH: `./babylon audit-local` runs the same read-only audit locally and stores it as a scan.

Scan a Linux server **with a login** for much better results (finds missing patches exactly, plus config problems):

```
export PW='your-ssh-password'
./babylon scan 10.0.0.5 -t credentialed --ssh-user audit --ssh-password-env PW --trust-new-hosts
```

Add `--audit-images` to also check the host's local **container images** for outdated packages. Each image is read with `docker image save` (no container is started), so the login must be in the `docker` group; images over `--image-max-mb` (2048) are skipped.

Scan a **Windows** host over WinRM (missing Microsoft updates plus security settings):

```
./babylon update-feeds --only msrc            # Microsoft fix data (about 30 MB per month)
export WPW='your-windows-password'
./babylon scan 10.0.0.8 -t credentialed --winrm-user scanner --winrm-password-env WPW --winrm-insecure-tls
```

Scan a **mixed fleet** (Linux, macOS, Windows, databases) from one inventory file, with no secrets in it (passwords are named by environment variable): `babylon fleet check fleet.yaml`, then `babylon fleet scan fleet.yaml --yes`. Each group runs as its own scan; a group whose credentials are missing is reported as not scanned, never downgraded to an unauthenticated scan. See `docs/examples/fleet.yaml`.

Add your own checks as YAML in `~/.babylon/checks/` (`babylon checks validate`, `babylon checks test`; see `internal/pack/builtin` for examples).

Keep track over time: `babylon trend` shows new and resolved findings per scan. `babylon triage add 42 --status accepted-risk --reason "patch window" --expires 90d` hides a finding until it expires. `babylon assets set 10.0.0.5 --criticality high` ranks that host's findings higher; `--fragile` stops active probes against it.

Get told only about change: put a webhook and/or an `email:` section (SMTP with STARTTLS or implicit TLS, password from an environment variable) in `~/.babylon/notify.yaml` (see `babylon notify test`) and scheduled scans send just the new findings.

Compliance view: `scans export 3 --compliance pci-dss-4` adds a per-control section (also `nist-800-53`, `iso-27001`). The mapping is Babylon's own, an evidence aid and not an assessment.

Audit a **database** (PostgreSQL, MySQL/MariaDB, MongoDB, SQL Server, Oracle) with a read-only login:

```
export DBPW='the-password'
./babylon scan 10.0.0.20 -t credentialed --db-user auditor --db-password-env DBPW
```

The audit refuses to send the password without TLS unless you add `--db-allow-plaintext`.
For MongoDB, a role with only the `getCmdLineOpts` and `viewUser` actions on the cluster resource is enough; it cannot
read any data (example in `deploy/lab/mongo/users.js`). For SQL Server, `GRANT VIEW ANY DEFINITION` is enough for every
rule except the blank/same-as-name password check, which needs `CONTROL SERVER` and otherwise reports "unknown". For Oracle, pass the service name with `--db-name` and
grant `CREATE SESSION`, `SELECT_CATALOG_ROLE`, `AUDIT_VIEWER` and `SELECT ON SYS.DBA_USERS_WITH_DEFPWD`.

Audit a **network device's saved config** (Cisco IOS/IOS-XE) without touching the device:

```
./babylon config-audit running-config.txt --host core-sw1
```

Other outputs: `scans export 3 --format nessus -o scan.nessus` gives a `.nessus` file. Schedules: pick "Repeat" when you start a scan in the web UI.

## What it does

- **Finds** hosts, ports, services and TLS problems (Nmap).
- **Checks** web apps and services for known CVEs and misconfigurations (Nuclei plus its own checks).
- **Matches** software versions to CVEs (NVD), and marks how sure it is: `confirmed`, `firm` or `tentative`.
- **Logs in over SSH** (read-only) to compare installed packages with distro advisories (OSV) and run about 30 hardening checks (accounts, services, network and kernel settings, Docker).
- **Logs in to a Mac over SSH** (read-only) to find missing macOS updates (Apple security releases) and check 9 security settings. Run `update-feeds --only apple` first.
- **Logs in to PostgreSQL, MySQL/MariaDB, MongoDB, SQL Server and Oracle** (read-only) to check encryption, authentication, network binding, risky features, privileges and account settings (35 rules).
- **Logs in to Windows over WinRM** (read-only) to find missing Microsoft updates (MSRC data) and check 15 security settings.
- **Ranks** results by actively exploited (CISA KEV), public exploit availability (Exploit-DB, Metasploit; metadata only), severity and exploit likelihood (EPSS).
- **Shows** results in a local web UI with filters and sortable columns.
- **Groups** results: "upgrade OpenSSL, fixes 24 CVEs" instead of 24 separate rows.

## Good to know

- Safe by default: no exploits, no denial-of-service. Intrusive checks need explicit flags.
- Public IP addresses are refused unless you add `--i-have-authorization`. Only scan what you own or may test.
- Want a hard limit? Put allowed IPs/CIDRs (one per line) in `~/.babylon/scope.txt`. Babylon then refuses to scan anything outside that list.
- Everything is stored in `~/.babylon/babylon.db`. Passwords for scanned hosts are never saved (they come from environment variables). The one thing you can save is your NVD API key (`babylon config set-nvd-key`): it goes in `~/.babylon/secrets.json` (mode 0600), outside any git repository, and is not part of `babylon backup`.
- It does not use Nessus or OpenVAS/Greenbone vulnerability content (licensing), so it will not match them on every check.
- Beta. What is verified on real systems and what is not:

  | Area | State |
  |---|---|
  | Network scan, 105 checks (51 Go, 54 YAML packs), CVE matching | measured on a 28-service lab: 20/20 measurable expectations hit (7 skipped), 0 forbidden findings (`babylon lab run`), re-checked in CI by the lab gate. Version matches: 428 of 485 could be judged against CVE descriptions, all correct; the other 12% name no range |
  | Linux audit over SSH (Debian, Ubuntu, Alpine, Rocky Linux, AlmaLinux) | verified against real containers and each distro's own security tooling (e.g. 49/49 on AlmaLinux 9.1; four holdout images the matcher was not tuned on) |
  | Nuclei web/CVE templates | **stalls on some machines** (`babylon doctor` tells you); see [known issues](docs/known-issues.md) |
  | Windows (WinRM), macOS (SSH), UDP stage | **experimental**: tested against fakes and mocks, not real hosts |

More detail: [ARCHITECTURE.md](ARCHITECTURE.md) · [status](docs/roadmap/STATUS.md) · [docs index](docs/README.md) · [roadmap](docs/roadmap/ROADMAP.md) · [known issues](docs/known-issues.md) · [changelog](CHANGELOG.md) · License: Apache-2.0
