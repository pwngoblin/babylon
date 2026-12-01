#!/usr/bin/env python3
"""Score a credentialed Babylon scan of a Debian/Ubuntu lab container against apt's own view.

Oracle = packages `apt-get -s dist-upgrade` would upgrade from a *security* pocket, mapped to source package names.
Usage:  compare_deb.py <container> <babylon-report.json>
Exit 1 when the oracle lists a package Babylon did not report.
"""
import json, subprocess, sys

container, report = sys.argv[1], sys.argv[2]
sh = r'''apt-get update -qq >/dev/null 2>&1
apt-get -s dist-upgrade 2>/dev/null | grep '^Inst' | grep -i security | awk '{print $2}' |
while read p; do dpkg-query -W -f '${source:Package}\n' "$p" 2>/dev/null; done | sort -u'''
r = subprocess.run(["docker", "exec", container, "sh", "-c", sh], capture_output=True, text=True, check=True)
oracle = {l.strip() for l in r.stdout.splitlines() if l.strip()}
rep = json.load(open(report))
audit = [h.get("credentialed_audit") or {} for h in rep["hosts"]]
if not any(a.get("result") == "ok" for a in audit):
    sys.exit(f"credentialed audit did not succeed: {audit}")
bab = {f["product"] for f in rep["findings"] if f["family"] == "Outdated package" and f.get("product")}
missed, extra = sorted(oracle - bab), sorted(bab - oracle)
print(f"oracle packages: {len(oracle)}  babylon packages: {len(bab)}  recall: {len(oracle & bab)}/{len(oracle)}")
print("missed (oracle says security update, Babylon silent):", missed or "none")
print("extra  (Babylon reports, oracle silent):             ", extra or "none")
sys.exit(1 if missed else 0)
