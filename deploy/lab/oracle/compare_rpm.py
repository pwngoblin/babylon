#!/usr/bin/env python3
"""Score a credentialed Babylon scan of an RPM-family lab container against the OS's own oracle.

Oracle = what `dnf check-update --security` says inside the container, mapped to source packages.
Usage:  compare_rpm.py <container> <babylon-report.json>
Exit 1 when the oracle lists a package Babylon did not report (a miss). Extras are printed, not fatal:
binary-vs-source naming makes some of them duplicates of one root cause.
Run babylon first:  babylon scans export <id> --format json > report.json
"""
import json, re, subprocess, sys

container, report = sys.argv[1], sys.argv[2]
sh = r'''dnf -q check-update --security 2>/dev/null | awk "NF==3{print \$1}" | sed -E "s/\.[a-z0-9_]+$//" | sort -u |
while read p; do rpm -q --qf "%{SOURCERPM}\n" "$p" 2>/dev/null | head -1 | sed -E "s/-[^-]+-[^-]+\.src\.rpm$//"; done | sort -u'''
oracle = {l.strip() for l in subprocess.run(["docker", "exec", container, "sh", "-c", sh], capture_output=True, text=True, check=True).stdout.splitlines() if l.strip()}
rep = json.load(open(report))
audit = [h.get("credentialed_audit") or {} for h in rep["hosts"]]
if not any(a.get("result") == "ok" for a in audit):
    sys.exit(f"credentialed audit did not succeed: {audit}")
bab = {f["product"] for f in rep["findings"] if f["family"] == "Outdated package" and f.get("product")}
missed, extra = sorted(oracle - bab), sorted(bab - oracle)
print(f"oracle packages: {len(oracle)}  babylon packages: {len(bab)}  recall: {len(oracle & bab)}/{len(oracle)}")
print("missed (oracle says update, Babylon silent):", missed or "none")
print("extra  (Babylon reports, oracle silent):    ", extra or "none")
sys.exit(1 if missed else 0)
