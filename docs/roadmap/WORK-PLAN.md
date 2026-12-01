# WORK-PLAN.md: work derived from the detection guide

Written 2026-11-29. Source: `nessus_replica_architecture_cve_detection_guide.md` (the "guide"), checked against the code and against `ARCHITECTURE.md`, `docs/roadmap/{PLAN,ROADMAP,STATUS}.md`, `docs/known-issues.md`. This file adds to `docs/roadmap/PLAN.md` (tracks T1-T6); it does not replace it. When a track here lands, its result goes into STATUS.md as usual.

## 1. What the guide asks for, and where Babylon stands

| Guide point | State | Evidence |
|---|---|---|
| Feeds: NVD, OSV, KEV, vendor advisories (MSRC, Apple, distro trackers) | mostly built | NVD, cvelistV5, KEV, EPSS, OSV (Debian, Ubuntu, Alpine, Rocky, Alma, language), MSRC, Apple, Exploit-DB, Metasploit. **Gap:** open vendor advisories (CSAF, PLAN track T3) not started; Vulnrichment not built |
| Check metadata: `cve_ids`, `cwe_ids`, `cpe`, `cvss`, `affected_versions`, `remediation` | partial | CVEs, CVSS, remediation carried. **Gap:** CWE is stored in the `cve` table but never reaches a finding, report or `.nessus`; pack and native checks cannot declare CVSS vector or CWE |
| Cardinality: one CVE can have several checks (banner + local package) and must merge | partial | Fingerprint is `hash(host, port, proto, CVE set)`, so Nuclei and the CPE matcher on the same port merge. **Gap:** a credentialed package finding is host-level (port 0, `pkg:` key), so the same CVE from Nuclei on port 80 and from the package audit stay two findings. A multi-CVE Nuclei template and per-CVE matcher findings also have different identities |
| Fact store (OS, ports, services, banners, packages) | built | `kb` table, `service`, `package`, `audit_session`; checks declare `Needs` and are skipped with a reason |
| Dual-mode engine: declarative rules + scripted plugins | half | Declarative **network** checks (YAML packs, 54) and Go checks (47). **Gap:** declarative rules over **local facts** (package versions, config values) do not exist: every audit rule (SSH, hardening, MAC, WIN, DB) is Go, so a user cannot add a local audit without recompiling |
| Decoupled advisory index, updated independently | built | `update-feeds --only ...`, `feed_state`. **Gap:** no feed versions per scan, no stale-feed warning in `doctor`, no backup command (ROADMAP item 10) |
| Backport limitation of banner matching | mitigated | tentative tier + caveat; credentialed audit supersedes banner guesses. Distro-aware banner matching (ROADMAP item 6) still open |

Everything else in the guide is already implemented, so the plan below covers only the gaps.

## 2. Tracks, in order

Order follows Nessus parity: report accuracy first (G1, G2), then audit-file parity (G3), then data breadth (G4). G5 is continuous.

### G1. One finding per (host, port, CVE) across engines
Goal: the guide's dedupe key. The same CVE seen by Nuclei, the banner matcher and a package audit is one finding with several evidence entries, and agreement raises confidence.
- Approach (recommended): merge in the correlation/report layer, **without changing stored fingerprints**. Fingerprints key triage decisions and history diffs (ARCHITECTURE 6.7), so changing them needs a migration and risks resurrecting hidden findings.
  - Host-scope package finding and a port-scope finding that share a CVE on the same host: show as one item in the report, sources listed, confidence the highest of the set, port-scope row folded under the package group.
  - Multi-CVE template versus per-CVE rows: group by CVE overlap, not by set equality.
- Tests: Nuclei CVE-X on :80 plus package CVE-X on the same host gives one report item with both sources; triage of either id still hides the merged item; diff between two scans is unchanged for an untouched finding (fingerprint golden test).
- Exit: lab Ubuntu container with a vulnerable package and a matching web banner shows one item, not two. Report counts drop, CVE counts do not.

> **G1 progress (2026-11-29):** merge built and unit/report tested (`internal/group/merge.go`). Open: the lab exit test and showing `also_seen` in the web UI findings tab.

### G2. Check metadata parity
> **G2 done 2026-11-29** (CWE on findings and in packs, vector validation). Open: `.nessus` CWE, score from vector, references.
- Findings carry `cwe_ids` (filled from the `cve` table at enrichment, like KEV/EPSS). Exposed in JSON, Markdown, HTML and `.nessus` (`cwe` element).
- Pack schema 2 (backward compatible): optional `cvss_vector`, `cwe`, `references` on a check. Validation rejects a malformed vector.
- Exit: a CVE finding in JSON shows its CWE; `babylon checks validate` rejects a bad vector; all built-in packs still pass.

### G3. Declarative local audit rules (credentialed packs)
> **G3 built 2026-12-01** (see STATUS). Open: porting a Go rule as proof, Windows/macOS sources.
Goal: a Nessus `.audit`-style layer, so local checks are data, with fixtures, controls and no recompile.
- Rule kinds, evaluated **only on facts the audit already collected** (no new commands, so the Go command allowlist stays the single place that decides what runs on a host):
  - `package`: name or source name, ecosystem comparator (dpkg, rpm, apk), `fixed` version or range; for software OSV does not cover or for internal advisories.
  - `config`: a key in collected `sshd -T`, sysctl, login.defs, `defaults` output or Windows policy compared with an operator (eq, ne, in, le, ge, absent). Unknown is never a pass.
- Same safety rules as T1: unknown keys rejected, RE2 only, each rule has a positive and a negative fixture, `controls:` for the compliance report.
- Port a few Go rules to YAML as proof, keep the Go ones (no big rewrite).
- Commands: `babylon checks list|validate|test` extended; user rules in `~/.babylon/audits/`.
- Exit: a user YAML rule fires on the lab Ubuntu/Debian/Alpine containers and shows in the per-control report; a malformed rule fails the scan instead of being skipped.

### G4. Advisory breadth and feed health
> **G4 first slice 2026-12-01** (template digest and pin, versions per scan in reports, doctor data health, backup/restore; see STATUS). Open: CSAF, Vulnrichment measurement.
- Nuclei template supply chain (conflict C6): record the template version and date per scan, show it in the report, let `update-feeds` pin to a given checkout, and add a test that the denied-protocol filter still removes `code`, `headless`, `fuzz` and `intrusive` templates from a hostile index.
- Feed health (ROADMAP 10): feed versions recorded per scan (`scan.feed_versions_json` exists, is unused), `doctor` warns on stale feeds and on low share of CVEs with usable ranges, `babylon backup` for `~/.babylon`.
- CSAF ingestion (PLAN T3): open vendor advisories where NVD CPE data is poor. Exit as in PLAN: a lab appliance sample gets a vendor-advisory finding that NVD matching missed.
- CISA Vulnrichment CPE enrichment: only if a measurement shows it adds ranges beyond cvelistV5 (ARCHITECTURE lists it as planned, STATUS never built it).

### G5. Proof (continuous, owner: user hardware needed)
Unchanged from PLAN T5: real Windows, RHEL/Rocky and macOS hosts, a Nuclei version guard in `doctor`, engine-level scale. Nothing in G1-G4 counts as done for a platform until it ran on that platform or says it was mock-tested only.

## 3. Rules check (self-audit before building)

| Rule | Where it comes from | How this plan complies |
|---|---|---|
| Nessus parity ranks the work; no DAST/web-app testing | memory, CLAUDE.md, PLAN rule 4 | all tracks are infrastructure; G3 maps to Nessus audit files; nothing crawls or fuzzes |
| Non-destructive; denied categories unreachable and tested | CLAUDE.md | G3 reads existing facts only, adds no host commands; new tests assert no new command enters the allowlist |
| No Greenbone/Tenable content | CLAUDE.md | G4 sources are CSAF/CVE.org/CISA; controls stay our own mapping |
| Every check has a positive and negative fixture | PLAN rule 3 | G2 and G3 require fixtures at load |
| Nothing is done until measured on lab or real host | PLAN rule 1 | each track has an exit test; unverified platforms are labelled mock-tested |
| Credentials from env, never stored | memory | untouched |
| Fingerprint stability | ARCHITECTURE 6.7 | G1 merges at report layer; golden test pins fingerprints |
| Keep STATUS.md updated; commit tested chunks often, never push unless asked | memory | STATUS/CHANGELOG updated as work lands; local commits after each tested chunk |
| Skipped roadmap items stay dropped unless asked | memory | no item from "Not planned" is revived; the guide's "Python/Lua plugins" is addressed in section 4, not built |

### G6. Opt-in allowlisted sudo for credentialed audits
> **G6 built 2026-11-30** (`internal/audit/sudo.go`, `--ssh-sudo`); unit-tested with a fake host. Lab check done (one rule unknown to pass; see STATUS). Firewall path not lab-verified (container has no firewall tool).
Today `sshd -T`, firewall state, `ss -p` and similar need root, so those rules come back "unknown" and real misconfigurations go unreported (validity). `--ssh-sudo` (default off) runs `sudo -n` only for the specific fixed read-only commands that need it, never arbitrary input. Test: a table asserting exactly which commands may be prefixed, and that nothing else can be. Exit: on the lab Ubuntu container the SSH rules go from unknown to pass/fail with a non-root login.

## 4. Conflict register (decided 2026-11-29)

Criteria, in order: security of the product, validity of findings, reliability, usability, then convenience. Docs were edited to match; the code was not changed by these decisions.

| # | Conflict | Decision and why |
|---|---|---|
| C1 | ARCHITECTURE/PRODUCT D10: age-encrypted credential store mapped by CIDR/tag. Memory + code: env var per scan, never stored | **Never stored.** No secret at rest, nothing to leak from `~/.babylon`. Cost: no scheduled credentialed scans (accepted). ssh-agent allowed later because no secret enters Babylon |
| C2 | CLAUDE.md "YAML/Python plugins" vs ARCHITECTURE "YAML-only" | **YAML-only.** External code would bypass the denylist model. CLAUDE.md edited. Local-facts rules (G3) give users the power instead |
| C3 | ROADMAP "dropped: scale proof, per-control compliance report, credentials in the UI" vs those being built (T2, T5) and memory saying the items were restored | Scale proof and compliance **kept and built**. Credentials in the UI **stay refused** (secrets in a browser session) |
| C4 | D9/ARCHITECTURE: optional allowlisted sudo vs STATUS: sudo not supported, so rules are "unknown" | **Build opt-in** (G6): it lifts validity without widening what runs |
| C5 | Guide: dedupe by (host, port, CVE) vs ARCHITECTURE 6.7: identity = CVE set | **Report-layer merge** (G1), fingerprints untouched: they key triage and history, and a wrong migration would resurrect hidden findings. Revisit per-CVE identity only if G1 proves insufficient |
| C6 | ARCHITECTURE: "Nuclei templates pinned by commit" vs code: `nuclei -update-templates` takes the latest | **Doc was wrong; code gets fixed** (G4): record the template version per scan, support pinning to a checkout, keep the denied-protocol filter as the safety net |
| C7 | ARCHITECTURE layout and schema vs real packages and migrations | **Code is the truth.** ARCHITECTURE notes it; migrations are authoritative |
| C8 | ROADMAP 7 "home-network mode" vs "Nessus replication only" | **Plain-language home mode dropped.** Device identification kept (Nessus does it) |
| C9 | PRODUCT "first report in 15 min" vs README "about 30 min" | Both true: 15 min needs an NVD API key. PRODUCT edited |
| C10 | README "~36 native checks" vs 101 (47 Go + 54 packs) | README corrected. STATUS stays the counted source |
| C11 | nessus-methodology status column ("in progress") vs built | Note added; `--thorough` is the one open item and would stay opt-in |
| C12 | Guide file untracked, generic | Move to `docs/reference/detection-guide.md` with the first G-track commit, only when you ask me to commit |

## 5. Build order

1. G1, G2 (report accuracy and metadata; lab-testable).
2. G6 (sudo, validity of credentialed audits).
3. G3 (declarative local rules).
4. G4 (feed health, template version and pinning, then CSAF).
5. G5 whenever you can provide a Windows, Rocky and Mac host.

## 6. Ideas backlog (added 2026-11-29)

Tiers decide what gets built. **A** = after G-tracks, in this order. **B** = only when A is done and measured. **C** = parked until you ask (widens scope or risk).

### Tier A: trust and finding power
| id | Idea | Exit test |
|---|---|---|
| A1 | Measure CPE false-positive rate: sample per product, publish the numbers in STATUS | **first table done 2026-12-01** (8 lab services, 300 matches, 0 inconsistent; see STATUS for what it does not show). Recall probe 2026-12-01: 189 unmatched-but-described CVEs reviewed by class, one real gap (vendor CNA vs NVD range disagreement, decision pending in STATUS). Open: more products |
| A2 | Real-tool oracles in the lab: Debian/Ubuntu/Rocky vs `apt`/`dnf updateinfo`, Trivy or Grype as a cross-check | automated test; mismatches listed |
| A3 | Lab regression gate in CI: fail on recall drop or any forbidden finding | workflow written 2026-12-01, `min_recall` 1.0; **not yet run on GitHub** |
| A4 | Explain view: per finding (evidence, method, confidence) and per host (why a check did not run) | **done 2026-12-01** (`scans explain`, API, web panels; see STATUS) |
| A5 | Edge-device KEV pack: read-only version/exposure checks for Fortinet, Citrix, Ivanti, Palo Alto, Cisco ASA, VMware, Exchange | each with fixtures; verified on real software where possible |
| A6 | Third-party software on Windows and macOS matched to NVD with a confidence tier | lab fixture host; false-positive rate measured as in A1 |
| A7 | Settle the Nuclei stall: known-good pinned binary checked by `doctor`, or fewer templates run natively | the 6 Nuclei lab expectations measured |
| A8 | Parser fuzzing for banners, Nmap XML, TLS, SNMP and SMB replies (was dropped; revived for product security) | **done 2026-12-01**: 12 targets, CI smoke job, no panics found (see STATUS for what is not covered) |

### Tier B: breadth and workflow
| id | Idea |
|---|---|
| B1 | Saved, named scan policies (create, edit, export, import) |
| B2 | KEV remediation deadlines ("fix by X, overdue by Y") in reports, UI and notifications |
| B3 | Executive summary and SLA tracking (time to fix, overdue trend) |
| B4 | Active Directory checks (needs credentials): LDAP signing, channel binding, stale privileged accounts, null sessions |
| B5 | Vulnerable libraries and containers on audited Linux hosts (jars, lockfiles, images) |
| B6 | Network devices: collect config over SSH; Juniper, Fortinet, Palo Alto rule sets; SNMPv3; ESXi/vCenter |
| B7 | Integrations: email, SARIF, Jira/GitHub issues, `.nessus` import |
| B8 | Scan windows and blackout calendar |
| B9 | Authorization record per scan (operator, scope, flags) exportable as an attestation |
| B10 | Faster scans: `ssl-*` scripts only where TLS is plausible |
| B11 | Hardening Babylon itself: run `gosec`, 0600 on DB and reports, optional report encryption, web token rotation, test that reports never contain credentials. **Done 2026-12-01 except `gosec`** (see STATUS) |
| B12 | Pack authoring guide, template and CI helper; signed community packs |

### Tier C: parked
Cloud configuration audits (AWS/Azure/GCP), `--thorough`, remote agents. Each widens scope; none is needed for the core goal.

## 6b. Track V: ground-truth targets (added 2026-11-29, ranks first in Tier A)

Goal: scan machines whose flaws are publicly documented, let Babylon find what it finds, and score it against the known list. This replaces "we think it works" with recall and precision numbers. It is the same work as A1, A2 and A3, so those three are delivered through V.

### Rules of the method
1. **Truth first.** The expected-findings manifest is written from public documentation (vendor README, the vulnerable-VM's published walkthrough, the distro's own package manager) *before* the scan, committed, and never edited to fit what Babylon reports. Existing lab rule, kept.
2. **Independent oracle where one exists.** For package audits the oracle is the OS itself (`apt list --upgradable`, `dnf updateinfo`, `apk upgrade --simulate`, `Get-HotFix` plus MSRC), not Babylon's own data.
3. **Train/holdout split.** Gaps found on a target may be fixed in Babylon, but then that target becomes *training*. Published recall is computed only on **holdout** targets that no check was written or tuned against. Without this, 100% recall is just overfitting (today's lab score has this problem: checks were written knowing the lab).
4. **Report more than recall:** recall per confidence tier, precision (false positives against the documented truth), "unknown" and skipped counts, and time per host.
5. **Safety.** Every target is local or on a host-only network; Babylon scans only what is named. Untrusted images run unprivileged, bound to 127.0.0.1, never `--privileged`; downloaded VM images are checksummed.

### Target catalogue (what each one proves, what it needs)
| id | Target | Proves | Runs here? |
|---|---|---|---|
| V1 | Stale-package Linux containers with SSH: Rocky 8 (RHEL family, today only unit-tested), Debian 11, Ubuntu 22.04, Alpine | credentialed patch audit vs the OS's own oracle | yes, arm64 images exist; needs Docker running |
| V2 | One-CVE service environments with documented CVEs (vulhub-style: Samba, Tomcat, ProFTPD, Redis, ActiveMQ, ...) | unauthenticated version and behaviour detection of real service CVEs | mostly via Docker; some amd64-only (emulated) |
| V3 | Metasploitable 2 (x86 VM on the user's Proxmox, fully documented flaw list: vsftpd 2.3.4 backdoor, Samba usermap, UnrealIRCd backdoor, distcc, weak Tomcat/MySQL/VNC credentials, r-services, NFS, old OpenSSH/Apache/BIND ...) | the classic "CTF box" test of unauthenticated depth | yes: user's Proxmox (x86), on an isolated bridge |
| V4 | Metasploitable 3 (Ubuntu 14.04, Windows 2008) | Windows unauthenticated depth, older Linux | yes: user's Proxmox; the Windows 2008 guest needs care on an isolated bridge |
| V5 | The Windows client already installed in the user's VMware AD lab | the **first real WinRM audit** and MSRC missing-patch accuracy against `Get-HotFix`; domain-joined, so also a first look at AD-side settings | yes; snapshot first, one dedicated read-only audit account, scan only that VM |
| V6 | ~~This Mac itself over SSH~~ | **dropped 2026-11-29: the user refuses Remote Login on the dev Mac.** The macOS audit stays mock/settings-tested until a separate Mac or macOS VM is offered | n/a |
| V7 | Public VulnHub-style boxes | extra holdout targets | mostly x86 |

### V1 result (2026-11-29)
Rocky 8 vs its own `dnf` oracle: 37/37 with a fresh feed, 36/37 with a 5-day-old one. Details in STATUS.md. Defects found, now work items:
- **D1 (trust, small):** the CLI scan summary must say when a credentialed login failed, as loudly as the report does (Nessus plugin 19506 parity). Do first.
- **D2 (validity, G4), partly done 2026-11-29:** Feeds page, STALE marker and heartbeat built. Done later the same day: scan reports and the CLI summary warn on stale or missing feed data (snapshot per scan). D1 (failed-login warning) is done.
- **D2 original text:** the report and the CLI summary must show feed age and warn when a feed relevant to the scan is older than a threshold; a stale feed currently looks identical to "no vulnerabilities". Raises the priority of the G4 feed-health item.
- **D3 (usability), done 2026-11-30:** group package findings by source package so `python3`, `python3-libs` and `platform-python` are one root cause.
- **D4 (lab only):** give each lab SSH host a distinct address so identical CVEs on two lab hosts stay separate findings (Linux can use 127.0.0.x; macOS needs `ifconfig lo0 alias`).
V1 follow-ups done 2026-12-01 (Debian, Ubuntu, Alpine plus three holdout images; table and defects D5, Ubuntu Pro in STATUS). D5 (stale finding text after package upgrades) fixed 2026-12-01 for audit findings. D4 (distinct lab addresses) done 2026-12-01. Still open: RHEL-family holdout, kernel and container-runtime packages.

### Order
V1 (no new hardware, closes the RHEL gap) -> V6 and V5 (real hosts, closes G5) -> V2 -> V3 via QEMU if you have no x86 machine -> V4/V7 if you can provide x86 hardware.

### Decisions and constraints from the user (2026-11-29)
- Proxmox (x86) is available: V3, V4 and V7 run there. Vulnerable VMs go on an **isolated bridge** (no uplink, no route to the home LAN); Babylon runs from a host on that bridge or a routed, firewalled path.
- The Windows client in the VMware AD lab is the V5 target. Rules: snapshot before any change, scan only that one VM (never the lab's domain controllers or the rest of the range), a dedicated audit account, and every setting change made on it is written down so it can be reverted.
- **No Remote Login on the dev Mac, ever** (V6 dropped).
- Downloaded VM images are checksummed and kept outside the repo.

## 7. Beyond Nessus (where open data and local storage let us win)

1. **Retro-match.** Store the inventory (packages, services, versions) per scan and re-evaluate old scans against new feeds without touching the host. "Is anything we scanned last month hit by today's KEV additions?" in seconds. Nessus needs a rescan for this. Depends on G4 feed versions. Priority: first of this list.
2. **Honest confidence on every finding** (already built): confirmed, firm, tentative, with the reason. Make it the headline of the report.
3. **Root-cause grouping and "fix this, close N CVEs"** (built): extend it with a saved fix order that accounts for asset criticality.
4. **Published, reproducible priority formula.** One page explaining KEV, EPSS, exploit availability, criticality and confidence, so anyone can audit the order. Tenable's score is closed.
5. **Configuration drift.** Not just new findings: what changed on a host between scans (packages, listening ports, services, settings). Natural from stored inventory.
6. **Reproducible scans.** Every scan records tool, feed and template versions (G4), so a report can be explained months later.
7. **Open check format.** YAML packs with fixtures and compliance mapping, readable and reviewable by anyone.
8. **CI mode.** Exit codes by severity or KEV, a baseline file, SARIF output: a scanner you can gate a pipeline with.

## 8. Scope honesty (what is too much)

- Three tracks in parallel is the limit before quality drops. Work one track at a time and finish it (code, tests, lab measurement, STATUS entry) before the next.
- The honest bottleneck is not ideas, it is verification. Windows, RHEL and macOS audits, the UDP stage and most pack checks have only run against mocks. Every new feature that cannot be verified makes the unverified pile bigger. Rule: each track must say how it will be measured before it starts.
- Tier B is a year of work on its own. It stays a list until Tier A is measured.
