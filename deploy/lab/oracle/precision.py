#!/usr/bin/env python3
"""A1: precision of version-based CVE matches, checked against a source Babylon does not match with.

Babylon matches a service's version against NVD affected-version ranges. This script re-checks each matched CVE
against the CVE's own description (written by the CNA, not derived from the NVD ranges): it extracts the version
statements ("before 6.2.7", "6.0.x before 6.0.16", "through 8.7", "from 2.4.49 before 2.4.51") and tests whether
the scanned version satisfies any. Verdicts per match:
  consistent    the description states a range that contains the version
  mentioned     no range, but the description names exactly this version (weaker evidence)
  inconsistent  the description states ranges and none contains the version  -> candidate false positive, review by hand
  unclear       no version statement could be parsed (description is generic)  -> not counted either way
Usage: precision.py [--fail-on-inconsistent] <babylon-report.json> [babylon.db]
Exit 1 with --fail-on-inconsistent when any match is inconsistent (a regression gate for false positives).
"""
import json, re, sqlite3, sys, os, collections

args = [a for a in sys.argv[1:] if not a.startswith("--")]
strict = "--fail-on-inconsistent" in sys.argv
report = json.load(open(args[0]))
db = sqlite3.connect(args[1] if len(args) > 1 else os.path.expanduser("~/.babylon/babylon.db"))

def vt(s):
    m = re.match(r"(\d+(?:\.\d+)*)", s.strip())
    return tuple(int(x) for x in m.group(1).split(".")) if m else None

def cmp(a, b):
    n = max(len(a), len(b)); a += (0,) * (n - len(a)); b += (0,) * (n - len(b))
    return (a > b) - (a < b)

VER = r"v?(\d+(?:\.\d+)+(?:[a-z]\d*)?(?:-?(?:r|rc|p|beta|alpha)\d+)?)"
BRANCH = r"(\d+(?:\.\d+)*)\.[xX*]"

def clauses(desc):
    out = []
    d = desc.replace("\n", " ")
    # "A.B.x before C" (branch limited)
    for m in re.finditer(BRANCH + r"\s+(?:versions?\s+)?(?:before|prior to|earlier than)\s+" + VER, d):
        out.append(("before", vt(m.group(2)), vt(m.group(1)), None))
    # "from S before F" / "S before F"
    for m in re.finditer(r"(?:from|starting (?:with|from|at)|beginning with|in)\s+(?:versions?\s+)?" + VER + r"\s+(?:and\s+)?(?:up to but not including|before|prior to|until)\s+" + VER, d):
        out.append(("range", vt(m.group(2)), None, vt(m.group(1))))
    # "S through T" / "S to T" / "S up to T"
    for m in re.finditer(VER + r"\s+(?:through(?: to)?|to|up to(?: and including)?)\s+" + VER, d):
        out.append(("through_range", vt(m.group(2)), None, vt(m.group(1))))
    # plain "before F", "prior to F", "earlier than F", "fixed in F"
    for m in re.finditer(r"(?<![xX*]\s)(?:before|prior to|earlier than)\s+(?:versions?\s+)?" + VER, d):
        out.append(("before", vt(m.group(1)), None, None))
    # list continuation: "before 8.0.3, 7.4.5, 7.2.10, and 6.2.19" / "before versions 1.23.2 and 1.22.1": each is a fixed version of its branch
    for m in re.finditer(r"(?:before|prior to)\s+(?:versions?\s+)?" + VER + r"((?:\s*(?:,|and|or)\s*" + VER + r")+)", d):
        for n in re.finditer(VER, m.group(2)):
            out.append(("before", vt(n.group(1)), vt(n.group(1))[:2], None))
    for m in re.finditer(r"fixed in\s+(?:[A-Za-z]+\s+){0,4}?" + VER, d):
        out.append(("before", vt(m.group(1)), None, None))
    # "through T", "up to T", "<= T", "T and earlier"
    for m in re.finditer(r"(?:through|up to(?: and including)?|<=)\s+(?:version\s+)?" + VER, d):
        out.append(("through", vt(m.group(1)), None, None))
    for m in re.finditer(VER + r"\s+and (?:earlier|prior|below|before)", d):
        out.append(("through", vt(m.group(1)), None, None))
    if re.search(r"\ball versions\b|\bevery version\b", d):
        out.append(("all", None, None, None))
    return [c for c in out if c[0] == "all" or c[1]]

def mentions(desc, v):
    for m in re.finditer(VER, desc):
        if vt(m.group(1)) == v:
            return True
    return False

def verdict(desc, ver):
    v = vt(ver)
    if v is None or not desc:
        return "unclear"
    cs = clauses(desc)
    if not cs:
        return "mentioned" if mentions(desc, v) else "unclear"
    for kind, bound, branch, lower in cs:
        if kind == "all":
            return "consistent"
        if branch and v[:len(branch)] != branch:
            continue
        if lower and cmp(v, lower) < 0:
            continue
        if kind in ("before", "range"):
            if cmp(v, bound) < 0: return "consistent"
        elif cmp(v, bound) <= 0:
            return "consistent"
    return "mentioned" if mentions(desc, v) else "inconsistent"

rows = collections.defaultdict(lambda: collections.Counter())
bad = []
for f in report["findings"]:
    if "cpematch" not in (f.get("engines") or []) or not f.get("cve_ids") or not f.get("version"):
        continue
    prod = f.get("product") or "?"
    ver = f["version"]
    ver = re.sub(r"^5\.5\.5-", "", ver)  # MariaDB handshake prefix, unwrapped by the matcher
    for cve in f["cve_ids"]:
        r = db.execute("select description from cve where cve_id=?", (cve,)).fetchone()
        v = verdict(r[0] if r else "", ver)
        rows[(prod, ver)][v] += 1
        if v == "inconsistent":
            bad.append((prod, ver, cve, (r[0] or "")[:260].replace("\n", " ")))

print(f"{'product':32} {'version':14} {'n':>4} {'range':>6} {'named':>6} {'inconsist.':>10} {'unclear':>8} {'precision (decided)':>20}")
tot = collections.Counter()
for (p, v), c in sorted(rows.items()):
    n = sum(c.values()); ok = c["consistent"] + c["mentioned"]; dec = ok + c["inconsistent"]
    prec = f"{ok/dec:.0%} of {dec}" if dec else "n/a"
    print(f"{p[:32]:32} {v[:14]:14} {n:>4} {c['consistent']:>6} {c['mentioned']:>6} {c['inconsistent']:>10} {c['unclear']:>8} {prec:>20}")
    tot.update(c)
dec = tot["consistent"] + tot["mentioned"] + tot["inconsistent"]
print(f"\nall: {sum(tot.values())} matches; decided {dec} ({tot['consistent']} by range, {tot['mentioned']} by named version, {tot['inconsistent']} inconsistent); unclear {tot['unclear']} ({tot['unclear']/max(1,sum(tot.values())):.0%})")
if bad:
    print("\nInconsistent (review by hand):")
    for p, v, cve, d in bad:
        print(f"- {p} {v} {cve}: {d}")

sys.exit(1 if strict and bad else 0)
