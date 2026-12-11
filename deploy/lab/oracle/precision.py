#!/usr/bin/env python3
"""A1: precision of version-based CVE matches, checked against a source Babylon does not match with.

Babylon matches a service's version against NVD affected-version ranges. This script re-checks each matched CVE
against the CVE's own description (written by the CNA, not derived from the NVD ranges): it extracts the version
statements ("before 6.2.7", "6.0.x before 6.0.16", "through 8.7", "from 2.4.49 before 2.4.51") and tests whether
the scanned version satisfies any. Verdicts per match:
  consistent    the description states a range that contains the version
  mentioned     no range, but the description names exactly this version (weaker evidence)
  inconsistent  the description states ranges and none contains the version  -> candidate false positive, review by hand
  unclear       no version statement could be parsed (description is generic)  -> second oracle, then not counted either way
Second oracle (for matches the description cannot judge, and only when the match came from NVD ranges): the ranges the CVE
Numbering Authority published in the CVE record itself (stored as source 'cna' / 'cvelist'), which NVD did not derive:
  cna-consistent    one of those ranges for the same vendor:product contains the version
  cna-inconsistent  such ranges exist and none contains the version  -> candidate false positive, review by hand
Third oracle (matches neither source can judge): hand verdicts in hand_verdicts.json next to this script, one per
CVE/product/version, each with the vendor source it was read from:
  hand-consistent / hand-inconsistent   counted as decided; a hand-inconsistent match is listed for the matcher to fix
Usage: precision.py [--fail-on-inconsistent] [--list-undecided] <babylon-report.json> [babylon.db]
       precision.py --self-test   (the description parser against measured phrasings; no report needed)
Exit 1 with --fail-on-inconsistent when any match is inconsistent by the description (a regression gate for false positives).
CNA-range disagreements are reported but never fail the run.
"""
import json, re, sqlite3, sys, os, collections

args = [a for a in sys.argv[1:] if not a.startswith("--")]
strict = "--fail-on-inconsistent" in sys.argv
list_undecided = "--list-undecided" in sys.argv
_hv_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hand_verdicts.json")
hand = {}
if os.path.exists(_hv_path):
    for e in json.load(open(_hv_path))["verdicts"]:
        assert e["verdict"] in ("consistent", "inconsistent") and e.get("source"), e
        hand[(e["cve"], e["product"], e["version"])] = e
self_test = "--self-test" in sys.argv
report = None if self_test else json.load(open(args[0]))
db = None if self_test else sqlite3.connect(args[1] if len(args) > 1 else os.path.expanduser("~/.babylon/babylon.db"))

def vt(s):
    m = re.match(r"(\d+(?:\.\d+)*)", s.strip())
    return tuple(int(x) for x in m.group(1).split(".")) if m else None

def cmp(a, b):
    n = max(len(a), len(b)); a += (0,) * (n - len(a)); b += (0,) * (n - len(b))
    return (a > b) - (a < b)

VER = r"v?(\d+(?:\.\d+)+(?:[a-z]\d*)?(?:-?(?:r|rc|p|beta|alpha)\d+)?)"
BRANCH = r"(\d+(?:\.\d+)*)(?:\.[xX*])+"  # "4.5.x", also "4.x.x"

def clauses(desc):
    out = []
    d = desc.replace("\n", " ")
    # "A.B.x before C" (branch limited)
    for m in re.finditer(BRANCH + r"\s+(?:versions?\s+)?(?:before|prior to|earlier than)\s+" + VER, d):
        out.append(("before", vt(m.group(2)), vt(m.group(1)), None))
    # "from S before F" / "S before F"
    # ("In versions 5.3 until 9.0.3", "in samba 4.0.0 before samba 4.9.15": a product name may stand before each version)
    for m in re.finditer(r"(?i)\b(?:from|starting (?:with|from|at)|beginning with|in)\s+(?:versions?\s+)?(?:[a-z][\w/-]*\s+){0,2}?" + VER + r"\s+(?:and\s+)?(?:up to but not including|before|prior to|until)\s+(?:versions?\s+)?(?:[a-z][\w/-]*\s+){0,2}?" + VER, d):
        out.append(("range", vt(m.group(2)), None, vt(m.group(1))))
    # "S through T" / "S to T" / "S up to T"
    for m in re.finditer(VER + r"\s+(?:through(?: to)?|to|up to(?: and including)?)\s+" + VER, d):
        out.append(("through_range", vt(m.group(2)), None, vt(m.group(1))))
    # plain "before F", "prior to F", "earlier than F", also with the product named in between ("Prior to Apache HTTP
    # Server 2.4.55"). The lookbehind skips branch phrases ("2.4.x before"), not words ending in x ("NGINX before").
    for m in re.finditer(r"(?<!\.[xX*]\s)(?:[Bb]efore|[Pp]rior to|[Ee]arlier than)\s+(?:versions?\s+)?(?:[A-Za-z][\w/.-]*\s+){0,4}?" + VER, d):
        out.append(("before", vt(m.group(1)), None, None))
    # hyphenated inclusive ranges: "2.4.0-2.4.39", "Affected 2.4.18-2.4.30,2.4.33"
    for m in re.finditer(r"(?<![\w.])" + VER + r"\s?-\s?" + VER + r"(?![\w.])", d):
        out.append(("through_range", vt(m.group(2)), None, vt(m.group(1))))
    # list continuation: "before 8.0.3, 7.4.5, 7.2.10, and 6.2.19" / "before versions 1.23.2 and 1.22.1": each is a fixed version of its branch
    # The product name may repeat ("before samba 4.4.16, samba 4.5.14 and samba 4.6.8"). A version on a branch the list
    # does not name is affected when it is below the highest fixed version: "prior to 7.5.16 and 8.5.3" leaves 8.2 unfixed.
    for m in re.finditer(r"(?i)(?:before|prior to)\s+(?:versions?\s+)?(?:[a-z][\w/-]*\s+)?" + VER + r"((?:\s*(?:,|and|or)\s*(?:[a-z][\w/-]*\s+)?" + VER + r")+)", d):
        bounds = [vt(m.group(1))] + [vt(n.group(1)) for n in re.finditer(VER, m.group(2))]
        for b in bounds:
            out.append(("before", b, b[:2], None))
        out.append(("list", tuple(bounds), None, None))
    for m in re.finditer(r"fixed in\s+(?:[A-Za-z]+\s+){0,4}?" + VER, d):
        out.append(("before", vt(m.group(1)), None, None))
    # "through T", "up to T", "<= T", "T and earlier"
    for m in re.finditer(r"(?:through|up to(?: and including)?|<=)\s+(?:version\s+)?" + VER, d):
        out.append(("through", vt(m.group(1)), None, None))
    for m in re.finditer(VER + r"\s+and (?:earlier|prior|below|before)", d):
        out.append(("through", vt(m.group(1)), None, None))
    for m in re.finditer(r"(?i)(?:from\s+)?" + VER + r"\s+(?:onwards|and (?:later|above|newer))", d):
        out.append(("from", vt(m.group(1)), None, None))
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
        if kind == "list":
            same = [b for b in bound if b[:2] == v[:2]]
            if same:
                if cmp(v, same[0]) < 0: return "consistent"
            elif cmp(v, max(bound)) < 0:
                return "consistent"
            continue
        if kind == "from":
            if cmp(v, bound) >= 0: return "consistent"
            continue
        if kind in ("before", "range"):
            if cmp(v, bound) < 0: return "consistent"
        elif cmp(v, bound) <= 0:
            return "consistent"
    # the version is named, but as the fixed version of a "before" statement: that is the opposite of affected
    for kind, bound, branch, lower in cs:
        if (kind in ("before", "range") and cmp(v, bound) == 0) or (kind == "list" and any(cmp(v, b) == 0 for b in bound)):
            return "inconsistent"
    return "mentioned" if mentions(desc, v) else "inconsistent"


def row_contains(r, v):
    """r = (exact, start_incl, start_excl, end_incl, end_excl); True/False/None (None: no usable bound)."""
    ex, si, se, ei, ee = r
    if ex:
        t = vt(ex)
        return None if t is None else cmp(v, t) == 0
    bounds = [vt(x) if x else None for x in (si, se, ei, ee)]
    if not any(b for b in bounds):
        return None
    for b, op in zip(bounds, ("si", "se", "ei", "ee")):
        if not b:
            continue
        c = cmp(v, b)
        if op == "si" and c < 0: return False
        if op == "se" and c <= 0: return False
        if op == "ei" and c > 0: return False
        if op == "ee" and c >= 0: return False
    return True

def second_oracle(cve, vendor_product, ver, from_nvd):
    """Judge a match from the CNA's own ranges. None when the match did not come from NVD or there is nothing to compare."""
    v = vt(ver)
    if not from_nvd or v is None or ":" not in vendor_product:
        return None
    vendor, product = vendor_product.split(":", 1)
    rows = db.execute("select version_exact, v_start_incl, v_start_excl, v_end_incl, v_end_excl from cpe_match "
                      "where cve_id=? and vendor=? and product=? and source in ('cna','cvelist') and vulnerable=1",
                      (cve, vendor, product)).fetchall()
    judged = [row_contains(r, v) for r in rows]
    judged = [j for j in judged if j is not None]
    if not judged:
        return None
    return "cna-consistent" if any(judged) else "cna-inconsistent"

# Phrasings measured on real CVE descriptions (Vulhub baseline, 2026-12-11): (description, version, verdict).
SELF_TEST = [
    ("All Samba versions 4.x.x before 4.9.17, 4.10.x before 4.10.11 and 4.11.x before 4.11.3 have an issue", "4.6.3", "consistent"),
    ("All Samba versions 4.x.x before 4.9.17, 4.10.x before 4.10.11", "4.9.17", "inconsistent"),
    ("A flaw was found in samba 4.0.0 before samba 4.9.15 and samba 4.10.x before 4.10.10.", "4.6.3", "consistent"),
    ("the samba client before samba 4.4.16, samba 4.5.14 and samba 4.6.8 used encryption", "4.6.3", "consistent"),
    ("the samba client before samba 4.4.16, samba 4.5.14 and samba 4.6.8 used encryption", "4.6.9", "inconsistent"),
    ("starting with version 7.4.0-beta1 and prior to versions 7.5.16 and 8.5.3 allows", "8.2.6", "consistent"),
    ("starting with version 7.4.0-beta1 and prior to versions 7.5.16 and 8.5.3 allows", "8.5.3", "inconsistent"),
    ("In versions 5.3 until 9.0.3, 8.5.9, 8.4.10, and 8.3.10, it is possible", "8.2.6", "consistent"),
    ("All versions of Samba from 4.0.0 onwards are vulnerable", "4.6.3", "consistent"),
    ("All versions of Samba from 4.0.0 onwards are vulnerable", "3.6.25", "inconsistent"),
    ("Oracle MySQL 5.5.x before 5.5.24, and MariaDB 5.5.x before 5.5.23", "5.5.23", "consistent"),
    ("nginx 0.5.6 through 1.13.2 are vulnerable", "1.13.3", "inconsistent"),
]
if self_test:
    bad = [(d, v, w, verdict(d, v)) for d, v, w in SELF_TEST if verdict(d, v) != w]
    for d, v, w, got in bad:
        print(f"FAIL {v}: want {w}, got {got}: {d}")
    print(f"self-test: {len(SELF_TEST) - len(bad)} of {len(SELF_TEST)} pass")
    sys.exit(1 if bad else 0)

rows = collections.defaultdict(lambda: collections.Counter())
bad = []
cna_bad = []
hand_bad = []
undecided = []
for f in report["findings"]:
    if "cpematch" not in (f.get("engines") or []) or not f.get("cve_ids") or not f.get("version"):
        continue
    prod = f.get("product") or "?"
    ver = f["version"]
    ver = re.sub(r"^5\.5\.5-", "", ver)  # MariaDB handshake prefix, unwrapped by the matcher
    for cve in f["cve_ids"]:
        r = db.execute("select description from cve where cve_id=?", (cve,)).fetchone()
        v = verdict(r[0] if r else "", ver)
        if v == "unclear":
            ev = f.get("evidence") or ""
            m = re.search(r"NVD affected range for ([^\s:]+:[^\s:]+):", ev)  # the exported finding carries vendor:product in its evidence
            sec = second_oracle(cve, m.group(1) if m else "", ver, bool(m))
            if sec:
                v = sec
                if sec == "cna-inconsistent":
                    cna_bad.append((prod, ver, cve))
        if v == "unclear" and (cve, prod, ver) in hand:
            v = "hand-" + hand[(cve, prod, ver)]["verdict"]
            if v == "hand-inconsistent":
                hand_bad.append((prod, ver, cve, hand[(cve, prod, ver)].get("note", "")))
        if v == "unclear":
            undecided.append((prod, ver, cve, (r[0] if r else "")[:300].replace("\n", " ")))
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
print(f"\nall: {sum(tot.values())} matches; decided by the description {dec} ({tot['consistent']} by range, {tot['mentioned']} by named version, {tot['inconsistent']} inconsistent); unclear {tot['unclear']} ({tot['unclear']/max(1,sum(tot.values())):.0%})")
print(f"second oracle (CNA/cvelist ranges, NVD-sourced matches only): {tot['cna-consistent']} consistent, {tot['cna-inconsistent']} inconsistent")
print(f"third oracle (hand verdicts from vendor sources): {tot['hand-consistent']} consistent, {tot['hand-inconsistent']} inconsistent; still undecided {tot['unclear']} ({tot['unclear']/max(1,sum(tot.values())):.1%})")
if hand_bad:
    print("\nFalse positives by hand verdict (fix the matcher):")
    for p, v, cve, note in hand_bad:
        print(f"- {p} {v} {cve}: {note}")
if list_undecided and undecided:
    print("\nUndecided:")
    for p, v, cve, d in undecided:
        print(f"- {p} {v} {cve}: {d}")
if cna_bad:
    print("\nInconsistent with the CNA's own ranges (review by hand):")
    for p, v, cve in cna_bad:
        print(f"- {p} {v} {cve}")
if bad:
    print("\nInconsistent (review by hand):")
    for p, v, cve, d in bad:
        print(f"- {p} {v} {cve}: {d}")

# only the description oracle gates: CNA-range disagreements are printed for review (some are ambiguous, for example a CVE
# whose text names one exact version while NVD gives a range), they do not fail the run
sys.exit(1 if strict and bad else 0)
