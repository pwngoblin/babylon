# Next steps (updated 2026-12-05, evening)

## Open pull requests (nothing is merged by Claude; the owner merges)
| PR | What | Note |
|---|---|---|
| #122 | warning for a live host with no port data, plus one retry of an instant-empty port scan | main merged in; conflict resolved |
| #123 | UI shows scans running in another process (migration `0016_scan_lease.sql`) | renumber if another branch adds a 0016 first |
| #124 | STATUS-LOG entries for the real-PC scan, the retry and AXFR; this file | docs only |
| #125 | fleet inventory (`babylon fleet check/scan`) | contains the already-merged assume-up commit; shrinks to its own diff |
| #127 | `dns-zone-transfer` native check (part of #74) | mock-tested only |

Merged: #121 (`--assume-up`). Issue #126: slow scans on filtered hosts.

## Git notes
- Signing key: `~/.ssh/id_ed25519_signing.pub` was missing and was recreated from the 1Password agent (fingerprint
  `SHA256:Ul9UI0u3...`). Signing and pushing need `SSH_AUTH_SOCK` to point at the 1Password agent:
  `~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock`. The default shell agent is empty.
- `~/.config/1Password/ssh/agent.toml` had two `vault` keys in one entry (the agent would not start); now two entries.

## Open tasks
- Windows PC (192.168.88.111): unauthenticated scans see only 7680/tcp (firewall). Real findings need the WinRM audit (#53):
  `Enable-PSRemoting` and a firewall rule for the Mac's IP only; undo afterwards. Needs the owner.
- Reference-scanner comparison on the lab (Nessus Essentials preferred; OpenVAS only as a yardstick, no adapter). Needs the owner.
- Start Docker, then give `dns-zone-transfer` a lab target (BIND with `allow-transfer { any; }`) and a manifest entry.
- #74 remaining families: IKE aggressive mode, RabbitMQ/AMQP, Cassandra, printers.
- Fleet follow-ups: report across groups, scheduled fleet scans, per-host credentials.
- Breadth: SQL Server/Oracle/MongoDB audits (#83), CSAF (#79), STIG-style packs (#91).
- Browser click-through of the UI changes in #123 and the `--assume-up` checkbox.
- `analysis/precision-more-products` has one unmerged commit (ca38381, no PR yet).
