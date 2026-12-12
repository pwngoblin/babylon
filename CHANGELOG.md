# Changelog

## Unreleased

### Changed
- Web UI: OLED dark theme only (true-black background, dark form controls); the light theme is gone.
- SSH: one finding per weakness instead of one "weak algorithms" item: weak encryption, CBC mode ciphers, weak MACs, weak key exchange and DSA host keys. Terrapin (CVE-2023-48795) is now decided from the server's algorithms (ChaCha20-Poly1305, or CBC with encrypt-then-MAC, without strict key exchange) and reported as a confirmed finding. The same CVE found by a version match and by a check on the same port is now one finding, named by the check.
- TLS: one finding per weakness instead of one "TLS Configuration Weaknesses" item per port, as Nessus reports them: SSLv2, SSLv3 (POODLE), TLS 1.0, TLS 1.1, no TLS 1.2/1.3, SWEET32, RC4, NULL, anonymous and export suites, Diffie-Hellman groups of 1024 bits or less (Logjam), expired, not yet valid, expiring and self-signed certificates, weak signature hashes and short RSA keys, each with its CVEs. SWEET32 and Logjam were not detected before. The Go handshake probe now only covers TLS ports Nmap's scripts did not describe, so nothing is reported twice.
- The same CVE found by a version match and by a check on the same port is one finding, named by the check (Terrapin was reported twice on OpenSSH 8.4).
- Findings are ordered KEV, then severity, then confidence (previously confidence before severity, which put confirmed informational findings above possible critical ones). The web UI shows times in local time.

### Added
- Lab: an OpenSSL 1.0.1f server (Heartbleed, CCS injection, FREAK) and a page loading old jQuery, so the Nmap vulnerability-script verdicts and the jQuery check are proven against live services.
- Web: an outdated jQuery loaded by a site's entry page is reported as "jQuery X < Y Multiple Cross-Site Scripting Vulnerabilities" with its CVEs (CVE-2011-4969 to CVE-2020-11023), the finding Nessus most often reports for web pages. The version comes from the page's script references or an inlined banner; an unversioned same-service jquery.js is fetched once for its banner, never from a CDN (with `--allow-active`).
- Web: session cookies without HttpOnly (and, on HTTPS, without Secure), and web servers that name an internal IP address when asked without a Host header, are reported, from Nmap's default `http-cookie-flags` and `http-internal-ip-disclosure` scripts (no extra traffic).
- Verdicts of Nmap's safe vulnerability scripts, which already ran in every scan but were never reported, are now findings: Heartbleed (CVE-2014-0160), OpenSSL CCS injection (CVE-2014-0224), Ticketbleed (CVE-2016-9244), MS15-034 HTTP.sys (CVE-2015-1635), ROCA keys (CVE-2017-15361), RealVNC authentication bypass (CVE-2006-2369) and the WordPress 4.7.0/4.7.1 REST API flaw (CVE-2017-1001000). No extra traffic; scripts known to misfire (http-vuln-cve2011-3192 flags nginx) are not reported.
- Services the light version scan leaves unnamed (PostgreSQL on a non-standard port) get one pass of Nmap's default version detection, so the checks that key on the service name run on them.
- Without root, UDP pack checks send their single request to their well-known ports directly (as the native SNMP, IKE and TFTP probes do); only a protocol answer makes a finding.
- "r-service (rsh) is likely listening" (tentative) for port 514 seen as tcpwrapped, which is how rshd looks to an unprivileged scanner.
- `babylon lab run` dials every expected TCP port before and after the scan; expectations whose service was down are reported as DOWN (not missed) and fail the run.
- TLS: certificates whose chain does not lead to a trusted authority (a private CA, or a missing intermediate) are reported as "TLS Certificate Cannot Be Trusted" (with `--allow-active`; one handshake per TLS port, verified against the system trust store).
- Apache and nginx banners without a distribution tag (Debian's nginx sends none) are answered from Debian/Ubuntu advisory data when another service on the host names the distribution (an SSH banner) and a release ships exactly that version; findings say the distribution was inferred and from what (#72).
- TLS: a certificate that does not cover the host name a target was given by is reported as "TLS Certificate Does Not Match the Host Name" (subject alternative names, wildcards; hosts scanned by address are skipped).
- Services Nmap leaves unnamed are named from exact replies in its fingerprint: Cassandra's CQL error frame and an HTTP status line answering Nmap's HTTP probes (an Express app on a non-standard port now gets the web checks).
- SSH: servers that still accept protocol version 1, and RSA or DSA host keys shorter than 2048 bits, are reported (from Nmap's default `sshv1` and `ssh-hostkey` scripts; no extra traffic).
- Web: pages that any site can frame (clickjacking) and login forms served over plain HTTP are reported (with `--allow-active`; one GET of the entry page per web service, redirects followed only on the same service).

### Fixed
- Lab: the "anonymous FTP" service never allowed anonymous login (its ANONYMOUS_ACCESS setting did nothing), so the anonymous-FTP check had never run on real software; the service now allows it and the lab expects "Anonymous FTP Login Allowed".
- Exposed Docker, Kibana, Consul, Jupyter, Prometheus, Grafana, Nomad and Alertmanager APIs were each reported twice (Babylon's check and a Nuclei template); they are now one finding, named by Babylon's check whichever engine ran first.
- Lab: Tomcat and Solr heaps are capped and Cassandra, Tomcat and Solr restart after an out-of-memory kill, so the whole lab fits the Docker VM; lab run 6 found 94 of 94 expectations with every service up.
- SSH host keys shorter than 2048 bits were missed on every OpenSSH 8.8 or later: Nmap's `ssh-hostkey` asks only for `ssh-rsa`, which those servers no longer advertise, so the RSA key was never read. With `--allow-active`, one SSH handshake per such port (offering rsa-sha2-512/256, stopped before authentication) now reads it. Found by a live lab scan.
- chargen detection matched only a stream that starts at "!"; it now accepts any block of the rotating pattern (TCP and UDP).
- X11 servers that accept any client are reported from Nmap's own X11 probe ("open") when the x11-access script is silent.
- A TLS port whose certificate Nmap's ssl-cert did not return (servers that prefer anonymous suites) is probed for its certificate, so expiry, self-signed, weak-hash and short-key findings are no longer lost.
- The scan summary lists at most six weak TLS suites per port (a legacy server listed over a hundred).
- **Scope:** the full unauthenticated template's Nmap script selection `(default or safe)` included broadcast scripts, which send to the local network segment whatever the targets are: a lab scan of 127.0.0.1 reached WS-Discovery devices on the LAN. `broadcast` is now a denied category, subtracted from every category expression.
- A host Nmap abandons at its host timeout comes back with no ports. It was stored as a host with every service closed and the scan reported "completed" (the lab scored 0%, and a diff would have shown every earlier finding as resolved). It is no longer stored, and the port scan job fails with a message, so the scan is "partial".
- End-of-life pack findings kept the title of the first scan that saw them ("Unsupported Elasticsearch 1.4.2" on a 6.8.23 server): a changed title of a version-based finding is now kept per scan.
- The targeted UDP scan now covers chargen (19), WS-Discovery (3702), Ubiquiti discovery (10001) and Memcached (11211): four UDP pack checks could never run.
- Distribution-tagged banners: a CVE fixed in a package revision uploaded before the release ("1.22.1-1" against Debian 12's 1.22.1-9) is no longer counted as fixed in a later update. A grouped finding's CVE list now follows the latest scan instead of keeping CVEs earlier scans reported (#72).
- Assets named "address:port" (from Nuclei targets without a scheme) no longer appear; existing ones are merged into their host by a database migration. Web UI: offset severity cards, "1 root causes", raw stage names.
- Merge resolutions on 2026-12-12 had dropped the host-name certificate check from the list of checks that run, the SSH key check's compliance mapping and six changelog lines; all restored, and a test now fails when a check is defined but not registered.
- SSH protocol 1 was reported twice (pack rule BBL-TCP-0001 from the port-22 banner, and the new `ssh-keys` check from Nmap's `sshv1`); the pack rule is retired.

## 0.1.2 (2026-12-11)

### Changed
- Progress toward replacing Nessus re-scored strictly: 49% (was 69%). Each area's score is now also capped by how much of Nessus's breadth it covers, and our own lab manifest no longer counts as an independent oracle (docs/roadmap/PROGRESS.md, PROGRESS-NOTES.md).

### Fixed
- UDP: hosts whose UDP ports only reach open|filtered still get the native UDP probes (TFTP always answers from a new port, so nmap never calls it open); a probe that gets an answer marks its port open; the CLI summary no longer lists open|filtered ports as services and shows the UDP stage. The lab TFTP server now really listens on 69 (#56).
- Safety: Nuclei templates that write to a shared cache never run: the tags `poisoning` and `cache-poisoning` are denied, and six templates tagged only `cache` (generic and Next.js cache poisoning, the Varnish PURGE) are denied by id, in the index and again with `-exclude-id` (#150).
- Nuclei: one template that never finishes against one server no longer ends the job. Isolating it in a full batch takes about eight halvings, and the 5-minute stall budget ran out one halving early, dropping every later template; the budget now fits a full bisection and resets once the culprit is found.
- Pack checks over HTTP fall back to plain HTTP when Nmap marked the port TLS but HTTPS did not match (a Traefik entrypoint answers both on one port).
- BBL-TCP-0005 recognises daytime answers without a weekday (xinetd sends "11 DEC 2026 10:16:37 UTC").
- Check packs: a version condition never matches Nmap's version ranges ("3.6 after 3.6.3, or 3.7.3 or later", "9.6.0 or later", "a - b"), and such a service counts as not assessed rather than passed. A TLS-only MongoDB 8.0 was reported as unsupported MongoDB 3.6 (#142).
- Samba's exact version is read from smb-os-discovery when Nmap gives only a range, so Samba CVEs (SambaCry) are matched; the rescue pass retries smb-os-discovery.
- Version findings keep the text of the scan that saw them (a server replaced on the same port no longer keeps the old product name).
- SMB guest check: a probe that gets no answer is retried and then reported as undetermined, not as a refused login.
- CVE matching: when NVD lists a product's affected versions one by one and the list stops short of what the CVE's description says for that branch ("5.5.x before 5.5.24"), a version in the gap is reported at tentative confidence, with the description named as the range's source (MySQL 5.5.23, CVE-2012-2122; #152).
- Build: Go 1.27.5 and golang.org/x/net 0.64.0 (GO-2026-7052, excessive CPU in HTTP/2 trailer handling); govulncheck was failing every CI run.

### Added
- MySQL and MariaDB handshakes and Ubuntu's PHP `X-Powered-By` name the exact Debian/Ubuntu package build; those are now matched against the distribution's advisories like the credentialed audit (Nmap's `http-headers` script is now run, nmap categories discovery,safe). Debian's PHP behind a Debian-tagged web server gets the distribution-tag verdict. Lab: Ubuntu MySQL and PHP 142 guesses to 0, a 2023 Debian MariaDB and PHP exactly the credentialed 19 and 62 (#72).
- Apache and nginx banners that name Debian or Ubuntu ("Apache/2.4.52 (Ubuntu)") are matched against that release's own advisory data instead of upstream NVD ranges: CVEs fixed in a later upstream version are firm, CVEs fixed in a package update of the same upstream version become one tentative finding naming the package version to check for, and CVEs the release never had are dropped. On a fully updated Ubuntu 22.04 that is 2 findings instead of 90 guesses; on a 2023 Debian 12 Apache it is exactly the credentialed scan's 72 CVEs (#72).
- Lab: 12 more real-software services for the pack and API checks (Apache status/info/WebDAV, nginx status and Basic auth, Prometheus, Alertmanager, node_exporter, etcd, CouchDB 2.3, Traefik, Grafana anonymous, Nomad, xinetd echo/daytime/chargen/telnet, Java RMI and JDWP); 19 manifest expectations. Oracle and SQL Server lab containers moved to the `audit` compose profile.
- 60 built-in Linux hardening audit rules in Babylon's own words (kernel and network sysctl, effective sshd settings, login.defs, pwquality), each fixture-tested and mapped to NIST SP 800-53; kernel settings are read from /proc/sys, so hosts without the sysctl tool are audited too (#91).
- 31 more built-in hardening rules (#91): unneeded services enabled at boot (systemd unit list), auditd and AppArmor enabled, /dev/shm, /tmp, /var/tmp and /home mount options, and PAM (lockout after failed logins, empty passwords, pwquality and password history in the stack). New declarative sources `unit`, `mount` and `pam`; the PAM stack files are read with one more fixed `cat`.
- Precision oracle: reads more CVE phrasings ("4.x.x before", product names inside ranges and lists, "onwards", unfixed in-between branches) and has a `--self-test` run in CI; measured on seven more products from the Vulhub baseline (#77).
- Credentialed scans can audit the host's local container images (`--audit-images`): each image's dpkg, distroless or apk package database is read from `docker image save` in memory, without starting a container, and matched against the distribution's advisories; findings name the image and the running containers that use it (#147).
- Credentialed Oracle audit (OR-001..007: network encryption not required, default passwords, PUBLIC EXECUTE on UTL_* packages, weak DEFAULT profile, DBA grantees, no unified audit policy, remote OS authentication); encryption is probed with a random user before any real credential is sent; verified on lab Oracle Database 23 Free.
- Baseline: ten Vulhub environments with their documented vulnerabilities as ground truth (`deploy/baseline`), scored with `babylon lab run --manifest deploy/baseline/manifest.yaml`.
- Credentialed SQL Server audit (MS-001..008: forced encryption read from the TDS pre-login, sa enabled, logins without the password policy, xp_cmdshell, other attack-surface options, mixed-mode authentication, sysadmin count, blank or name-as-password logins) through the same `--db-user` flags. SELECT-only statements; verified on lab SQL Server 2022.
- Version CVEs on a side listener (Jenkins agent port 50000) are reported once, on the web UI, when the scan matched the same version there; the side port keeps one info finding pointing to it (#154).
- Credentialed MongoDB audit (MG-001..005: access control, TLS, binding to every interface, too many fully privileged users, server-side JavaScript) through the same `--db-user` flags. Three allowlisted read-only commands, enforced before anything is sent; verified on lab MongoDB 8.0 and 4.4.
- Tests: fake nmap and nuclei are a small Go program (`internal/testutil/faketool`) instead of shell scripts, so the scan pipeline tests also run on Windows (#55).
- Findings carry CWE weakness classes (`cwe_ids`); checks can declare `cwe` and `cvss_vector`.
- Updates started from the command line are visible on the Feeds page; only one update can run at a time; the write-ahead log is truncated after each feed.
- Feeds page in the web UI and a shared `internal/feeds` package: data age with an out-of-date warning, update from the browser with a live log, heartbeat lines in the CLI for long feeds, and `update-feeds --status` marks stale data. Scans and updates cannot overlap.
- A failed credentialed login is now a loud WARNING in the CLI scan summary.
- One finding per vulnerability across sources: a network-side finding for a CVE that a package audit already reports on the same host is folded into the package finding (`also_seen` in JSON, shown in Markdown and HTML). Counts drop, CVE lists do not, nothing is re-keyed.
- Check packs: declarative YAML checks (passive and probe) with built-in and user packs, per-check test fixtures and `babylon checks list|validate|test`. 22 built-in pack checks.
- Compliance report: `scans export --compliance nist-800-53|pci-dss-4|iso-27001` adds a per-control pass/fail/not-assessed section (JSON, Markdown, HTML, web export). Every check and audit rule is mapped.
- 32 more pack checks (101 checks in total) (management interfaces, STARTTLS/TLS-less mail and FTP, JDWP, RMI, r-services, more end-of-life versions).
- Triage workflow: `babylon triage` marks findings accepted-risk (with expiry) or false-positive, carried across scans and shown in reports.
- Asset inventory: `babylon assets` sets criticality (ranks findings), fragile (no active probes) and tags.
- `babylon trend` and `/api/trends`: findings over time with new and resolved per scan.
- Webhook notifications for new findings only (`~/.babylon/notify.yaml`, `babylon notify test`).
- Synthetic scale test (5,000 hosts, 65,000 findings); fixed two slow queries it exposed (findings listing and the asset list).
- Credentialed PostgreSQL and MySQL/MariaDB audits (`--db-user`, `--db-password-env`): 15 read-only rules, refuses plaintext logins by default.
- SMB guest-access check: detects servers that grant a session to unknown users and lists readable shares (read-only).
- `babylon config-audit`: offline Cisco IOS/IOS-XE hardening audit of an exported config (13 rules), stored as a scan so compliance, triage and trends work.
- Web UI: Assets, Trends and Triage pages and a triage form on each finding.
- Web UI: live progress panel on a running scan (stage, percent, elapsed, rough time left); fixed a crash on the Findings and Hosts tabs while a scan had no results yet (the report JSON sent null instead of []).
- `docs/roadmap/PLAN.md`: plan for closing the gap to Nessus.
- Check packs: `when.unless` excludes services a check cannot judge (fields as in passive `match`); an excluded service is skipped, never passed. BBL-HTTP-0022 no longer judges Tomcat, whose Allow header lists PUT whether or not PUT is enabled (#153).
- GitHub issues follow a finding through its life: one issue per finding keyed by its finding id (a changed title no longer opens a duplicate), a comment when a later scan no longer sees it (`close_resolved: true` also closes it), and the closed issue is reopened when the finding comes back. Issues opened by earlier versions are still recognised (#90).

## 0.1.1

Everything since v0.1.0.

**Added**
- Exploit availability tags (Exploit-DB, Metasploit metadata; no exploit code) used in ranking, reports and `.nessus`.
- macOS credentialed audit over SSH: missing updates from Apple security releases, end-of-support, 9 hardening rules.
- Native probes: LDAP anonymous bind, TFTP, NTP mode 6, IPMI cipher suites, Erlang EPMD.
- Ground-truth lab: `babylon lab up|run|check` scores a scan against `deploy/lab/manifest.yaml` (recall and false positives).
- 17 more real lab services (databases, brokers, LDAP, SNMP, SMB, TFTP, rsync, Consul) and four credentialed-audit hosts.
- `babylon doctor` Nuclei self-test; CI (build, vet, race tests on Linux/macOS/Windows, `govulncheck`, `staticcheck`) and a signed, SBOM-carrying release workflow.

**Fixed (found by the lab)**
- SMB signing and SMBv1 checks never ran: Nmap host-level script results were not read.
- SSH weak-algorithm check never fired: Nmap only reports algorithm counts unless verbose; names are now read from its tables.
- Memcached check required a "version" line that real output does not contain.
- A check reporting two findings on one port (for example end-of-life MariaDB without TLS) merged them into one.
- TFTP probe dropped real server replies (they come from a new source port).
- Nmap version ranges and wildcards (`9.6.20 - 9.6.23 or 11.14 - 11.18`, `2.2.X`, `4`) were matched as a precise version, producing wrong CVEs.
- Nuclei could hold a scan for 45 minutes when it stalls; now batched with deadlines, bisected, and capped (see docs/known-issues.md).

**Measured.** Lab recall on non-Nuclei checks: 19/19 expected findings, 0 forbidden findings. Nuclei-dependent expectations (6) are
not measured on the development machine because Nuclei stalls there. See docs/roadmap/STATUS.md.

**Experimental (never run against a real host).** Windows WinRM audit, UDP stage, RHEL-family audit, macOS audit over SSH.
