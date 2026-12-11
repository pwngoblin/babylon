# UDP stage against real lab UDP services, as root (#56, 2026-12-11)

**How:** Babylon (linux/arm64 build) and nmap 7.97 in an Alpine container on the lab's Docker network, running as
root inside the container (no sudo on the Mac, and no Docker Desktop port forwarding in the UDP path). Scan:
`full_unauth --allow-active --ports 1-1024` against the four lab UDP services: ike-aggressive (500), dns-open (53),
tftp-open (69), snmp-public (161).

**First run: three problems**
1. The CLI summary listed 51 `open|filtered` UDP ports (no reply, partly because Linux rate-limits ICMP port
   unreachables) as services, about 12 per host. The stored states and the reports were already right; the CLI
   printed every row. Now only answered ports are listed, with one line counting the unanswered ones.
2. TFTP was missed: the native stage only planned hosts with a plainly `open` service, and a UDP-only TFTP host has
   none (TFTP replies from a new source port, so nmap's version probe never sees an answer: `open|filtered`). Hosts
   with unanswered UDP ports are now planned too, and a UDP probe that gets a protocol answer marks its port `open`.
3. The lab TFTP server never existed on port 69: the `kalaksi/tftpd` image listens on 1069 and compose mapped 69 to
   nothing. Fixed with `TFTPD_BIND_ADDRESS=0.0.0.0:69`. The manifest's `udp-return-path` gate stays: a probe through
   Docker Desktop's 127.0.0.1:69 forward still gets no reply (checked with nc), so on a Mac the expectation needs an
   in-network scan or a Linux Docker host.
Also: the stage summary had a fixed list without `udpscan` (and the DB, Windows and cpematch-web stages).

**After the fixes:** 4 live hosts, 5 open services (500/udp, 53/udp + 53/tcp, 69/udp, 161/udp), 48 unanswered UDP
ports counted and not listed, 4 findings: IKE aggressive mode with PSK, DNS recursion, TFTP reachable, SNMP public.

**nmap by hand** (`nmap -Pn -sU -p <Babylon's 17 UDP ports> -sV --version-light --open`, same container): `open` on
500, 53 and 161, and nothing else; TFTP is `open|filtered` there. Babylon agrees on the three and confirms TFTP with
its own read request (an ERROR "File not found" reply; no file is transferred).

**Not done:** the NSE-rescue idea from the issue (rerun UDP scripts that return nothing): no UDP script came back
empty here, so nothing to measure it on. `tftp-open` fired on real software for the first time (checks fired 47 →
48 of 107). Scores unchanged (the issue's estimate is +0.3, below one point).
