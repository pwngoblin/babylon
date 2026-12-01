#!/usr/bin/env python3
"""Score a credentialed Babylon scan of a Debian/Ubuntu lab container against apt's own view.

Two oracles, both from `apt-get -s dist-upgrade` inside the container, mapped to source package names:
  security  upgrades whose candidate comes from a *security* pocket. Recall: Babylon must report every one.
  any       every upgrade apt would make. Precision: Babylon must not report a package apt considers current.
Debian point releases ship security fixes in the main/oldstable pocket, so a fix can be in `any` but not in
`security`: those show as "reported, not security-labelled" and are expected. Findings whose only fix is in
Ubuntu Pro (ESM) cannot be offered by apt without Pro; they are listed separately, not counted as false positives.
Usage:  compare_deb.py <container> <babylon-report.json>
Exit 1 on a miss (security upgrade Babylon did not report), a false positive, or a failed audit.
"""
import json, subprocess, sys

container, report = sys.argv[1], sys.argv[2]
sh = r'''apt-get update -qq >/dev/null 2>&1
for kind in security any; do
  echo "== $kind"
  if [ $kind = security ]; then apt-get -s dist-upgrade 2>/dev/null | grep '^Inst' | grep -i security; else apt-get -s dist-upgrade 2>/dev/null | grep '^Inst'; fi |
  awk '{print $2}' | while read p; do dpkg-query -W -f '${source:Package}\n' "$p" 2>/dev/null; done | sort -u
done'''
r = subprocess.run(["docker", "exec", container, "sh", "-c", sh], capture_output=True, text=True, check=True)
sets, cur = {"security": set(), "any": set()}, None
for l in r.stdout.splitlines():
    if l.startswith("== "):
        cur = l[3:]
    elif l.strip() and cur:
        sets[cur].add(l.strip())
rep = json.load(open(report))
audit = [h.get("credentialed_audit") or {} for h in rep["hosts"]]
if not any(a.get("result") == "ok" for a in audit):
    sys.exit(f"credentialed audit did not succeed: {audit}")
pkgs = [f for f in rep["findings"] if f["family"] == "Outdated package" and f.get("product")]
is_pro = lambda f: "Ubuntu Pro" in (f.get("evidence") or "")
std = {f["product"] for f in pkgs if not is_pro(f)}
pro_only = {f["product"] for f in pkgs if is_pro(f)} - std
bab = std | pro_only
sec, anyup = sets["security"], sets["any"]
missed = sorted(sec - bab)
fp = sorted(std - anyup)  # a Pro-only finding on a package apt calls current is legitimate: apt cannot see the ESM fix
other = sorted((bab & anyup) - sec - pro_only)
both = sorted(pro_only & sec)
print(f"apt security upgrades: {len(sec)}  apt any upgrades: {len(anyup)}  babylon packages: {len(std)} standard + {len(pro_only)} Pro-only")
print(f"recall (security upgrades reported, standard or Pro): {len(sec & bab)}/{len(sec)}")
print("missed (apt security upgrade, Babylon silent):      ", missed or "none")
print("false positives (Babylon reports, apt says current): ", fp or "none")
print("reported, upgradable but not security-labelled:     ", other or "none")
print("Pro-only findings (fix needs Ubuntu Pro):           ", sorted(pro_only) or "none")
print("  of which apt also offers a security upgrade:      ", both or "none")
sys.exit(1 if missed or fp else 0)
