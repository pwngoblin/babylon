# Checks that had never run on real software, and what running them found (2026-12-12)

**Gap:** the pack-proof entry (2026-12-11) listed checks that never ran against real software because the lab had no
such service. This puts real services behind most of them, each misconfiguration checked by hand first.

**Lab additions:** Elasticsearch 6.8 (no security), Kibana 6.8, Solr 8.11, Jupyter Notebook without token, dockerd on
TCP 2375, Xvfb accepting any client with x11vnc without password, PostgreSQL 13 (end of life), rexec/rlogin/rsh and
finger from xinetd, chargen over UDP, Memcached with UDP on. Left out: rpcbind and mDNS (macOS holds UDP 111 and 5353
itself; the rpcbind image also needed netbase and a lower descriptor limit, recorded in git history).

**Found by running them (all fixed, with tests)**
- **Scope:** `full_unauth`'s script selection `(default or safe)` pulled in Nmap's broadcast scripts:
  broadcast-wsdd-discover reached WS-Discovery devices on the LAN from a scan of 127.0.0.1. `broadcast` is now a
  denied category. The prerule scripts left in the selection act only with script arguments Babylon never passes.
- **Silent data loss:** Nmap gave up on the lab host at fast-lan's 8-minute host timeout. It returns such a host
  with no ports; Babylon stored it with every service closed and called the scan completed (recall 0%, and a diff would
  have shown every earlier finding as resolved). Timed-out hosts are no longer stored and the job fails, so the scan
  is partial. The lab moved to the standard timing profile.
- **Unnamed services:** `--version-light` leaves PostgreSQL on 15432 unnamed, so every PostgreSQL check skipped it. An
  identify pass now runs Nmap's default version detection once on only the ports left unnamed.
- **UDP without privilege:** the UDP port scan needs root, so the UDP pack checks never ran unprivileged. They now
  send their single request to their well-known ports directly (as the native SNMP, IKE and TFTP probes do and as
  Nessus's UDP plugins do); only a protocol answer makes a finding. Chargen, WS-Discovery, Ubiquiti and Memcached ports
  were also missing from the privileged UDP scan's list.
- **chargen:** the check expected the line that starts at `!`; chargen rotates its start, so it passed only by luck.
  It now matches any full block of the cycle (TCP and UDP).
- **rsh:** rshd closes connections from unprivileged source ports, so Nmap without root sees `tcpwrapped` on 514. A
  tentative "likely rsh" check reports that, saying why it is not certain.
- **X11:** Nmap's x11-access script is silent against Xvfb `-ac`; Nmap's own X11 probe reports `(open)`, which the
  check now accepts.
- **Stale titles:** "Unsupported Elasticsearch 1.4.2" on a 6.8.23 server: end-of-life findings name the version only in
  the title, so the per-scan text rule skipped them. A changed title of a version-based finding now counts.

**Lab preflight:** `babylon lab run` now dials every expected TCP port before and after the scan. An expectation whose
service is down is reported as DOWN, is left out of recall, and fails the run, instead of counting as a detection miss.
This happened twice tonight: Elasticsearch (run 4) and Juice Shop (run 5) were killed by the Docker VM's out-of-memory
killer in the middle of a scan. Both now have `restart: unless-stopped`. The lab (about 70 containers) is tight in a
7.7 GB Docker VM.

**Also found by the runs:** `--version-all` in the identify pass overran its 5-minute limit on three ports (the
partial XML had no host, and the pass claimed "none could be named"). Default intensity named PostgreSQL in 2m48s, and
a killed pass is now recorded as an error. On the weak-TLS server, ssl-cert returned nothing (it prefers anonymous
suites), so the certificate findings were lost: tls-probe now fetches the certificate for such ports and reports only
certificate issues.

**Measured:**
- Run 3: 67/73.
- Run 4: 76/83 (92%). Elasticsearch and Kibana down, PostgreSQL unnamed, three weak-TLS certificate findings missing.
- Run 5 (all fixes): **81/81 measured expectations hit (100%)**, 0 forbidden findings, 2 skipped by design (DNS
  recursion needs root; TFTP needs a UDP return path). The run reports FAIL only because Juice Shop's two expectations
  were DOWN (container OOM-killed).

**Score:** unchanged (these are breadth and correctness inside unauthenticated detection; its cap is plugin breadth).
