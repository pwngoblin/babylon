#!/usr/bin/env python3
"""Score a credentialed Babylon scan of an Alpine lab container against apk's own view.

Oracle = packages `apk upgrade --simulate` would upgrade, mapped to their origin (source) package.
Alpine has no separate security pocket, so the oracle also lists plain bug-fix upgrades: a "missed" package
needs a look (security fix, or not?) before it counts as a Babylon miss. Extras (Babylon reports, apk says up
to date) are real defects: the host has the fixed version.
Usage:  compare_apk.py <container> <babylon-report.json>
Exit 1 when Babylon reports a package apk considers current (a false positive) or the audit failed.
"""
import json, re, subprocess, sys

container, report = sys.argv[1], sys.argv[2]

def sh(cmd):
    return subprocess.run(["docker", "exec", container, "sh", "-c", cmd], capture_output=True, text=True, check=True).stdout

sh("apk update -q")
upgr = {m.group(1) for m in re.finditer(r"Upgrading (\S+) \(", sh("apk upgrade --simulate 2>&1"))}
origin = {}
for line in sh("apk list -I 2>/dev/null").splitlines():
    m = re.match(r"^(\S+?)-\d\S* \S+ \{(\S+)\}", line)
    if m:
        origin[m.group(1)] = m.group(2)
oracle = {origin.get(p, p) for p in upgr}
rep = json.load(open(report))
audit = [h.get("credentialed_audit") or {} for h in rep["hosts"]]
if not any(a.get("result") == "ok" for a in audit):
    sys.exit(f"credentialed audit did not succeed: {audit}")
bab = {f["product"] for f in rep["findings"] if f["family"] == "Outdated package" and f.get("product")}
extra, notrep = sorted(bab - oracle), sorted(oracle - bab)
print(f"apk upgradable origins: {len(oracle)}  babylon packages: {len(bab)}  agreed: {len(oracle & bab)}")
print("upgradable but Babylon silent (check: security fix or plain update?):", notrep or "none")
print("Babylon reports, apk says current (false positive):                 ", extra or "none")
sys.exit(1 if extra else 0)
