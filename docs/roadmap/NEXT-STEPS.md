# Next steps (updated 2026-12-09)

## Open pull requests (nothing is merged by Claude; the owner merges)
| PR | What | Note |
|---|---|---|
| #131 | fix main's Windows CI (fleet key-path test compared with `/`) | test-only; every PR's Windows job fails until it merges |
| #128 | polite scans: firewalled hosts skip the inter-probe delay (#126) | 1,000 dropped ports in 203 s instead of ~17 min; not yet re-run on the real PC |
| #129 | native checks: Cassandra unauth, AMQP anonymous, printer raw port (#74) | real RabbitMQ/Cassandra both ways; lab adds Cassandra (~1 GB RAM) |
| #130 | native check: IKEv1 aggressive mode with PSK (#74) | real strongSwan both ways; new lab target `deploy/lab/ike` |
| #132 | this file | docs only |
| #133 | parser names `unknown` services from an exact AMQP header in Nmap's fingerprint | useful once #129 merges |

#129 and #130 both append to STATUS-LOG.md: the second to merge needs a trivial conflict fix (merge main into it; no
force-push). After both, README should say 106 checks (52 Go).

Merged since 2026-12-05: #121 to #125, #127.

## Git notes
- Signing and pushing need `SSH_AUTH_SOCK` to point at the 1Password agent:
  `~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock`. The default shell agent is empty. A fetch or push
  that times out is waiting for Touch ID.
- Do not rebase a pushed branch (force-push is refused); merge main into it instead.

## Open tasks
- Windows PC (192.168.88.111): re-run the 1,000-port `polite` scan with #128 to measure the real gain; real findings need
  the WinRM audit (#53): `Enable-PSRemoting` and a firewall rule for the Mac's IP only; undo afterwards. Needs the owner.
- Reference-scanner comparison on the lab (Nessus Essentials preferred; OpenVAS only as a yardstick, no adapter). Needs the owner.
- `dns-zone-transfer` still has no lab target (BIND with `allow-transfer { any; }`) and manifest entry.
- Fingerprint signatures (#133) cover AMQP only; add others (e.g. CQL, MQTT) as real fingerprints are collected.
- `babylon lab up` fails on macOS until `sudo sh deploy/lab/aliases.sh` has added the 127.0.0.2-8 loopback aliases.
- Close #70 (Nuclei stall: fixed and confirmed in CI) and, once #129 and #130 merge, #74.
- Fleet follow-ups: report across groups, scheduled fleet scans, per-host credentials.
- Breadth: SQL Server/Oracle/MongoDB audits (#83), CSAF (#79), STIG-style packs (#91), device identification (#73).
