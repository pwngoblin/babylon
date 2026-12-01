#!/usr/bin/env python3
"""A1 recall probe: CVEs whose own description says they affect the scanned version but that Babylon did not match.

There is no complete list of "all CVEs that apply to Redis 5.0.14", so this is a cross-check, not a measurement of
recall. For each service in a lab report it finds CVEs whose description names the product and states a version
range containing the scanned version (same extraction as precision.py, applied only to the 90 characters after the
product name), removes the ones Babylon matched, and sorts the rest by what the local CVE data says:
  A  ranges exist for this product and exclude the version  -> NVD is usually more precise than the prose
                                                              (per-branch fix versions, a lower bound the prose omits)
  B  ranges exist only for other products                    -> the prose mentions the product in passing (noise)
  C  no ranges at all                                        -> noise or data that cannot be matched
Class A is split: *coarse* (the prose gives no lower bound or only a branch-wide span) and *explicit* (the prose
states "from X through Y" with a lower bound and the ranges disagree): the explicit ones are the interesting
disagreements and are printed for review.
Usage: recall.py <babylon-report.json> [babylon.db]
"""
import json, os, re, sqlite3, sys, collections

args = [a for a in sys.argv[1:] if not a.startswith("--")]
sys.argv = [sys.argv[0]] + args
src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "precision.py")).read().split("rows = collections")[0]
exec(src)  # report, db, vt, cmp, clauses, verdict

TARGETS = {  # product as Babylon names it -> description keywords, (vendor, product) pairs in NVD data
    "Redis key-value store": (["Redis"], [("redis", "redis"), ("redislabs", "redis")]),
    "OpenSSH": (["OpenSSH"], [("openbsd", "openssh")]),
    "nginx": (["nginx", "NGINX"], [("f5", "nginx"), ("nginx", "nginx"), ("igor_sysoev", "nginx")]),
    "Apache httpd": (["Apache HTTP Server", "Apache httpd"], [("apache", "http_server")]),
    "consul": (["Consul"], [("hashicorp", "consul")]),
    "vsftpd": (["vsftpd"], [("vsftpd_project", "vsftpd"), ("vsftpd", "vsftpd")]),
    "MariaDB": (["MariaDB"], [("mariadb", "mariadb")]),
    "MongoDB 4.4.30": (["MongoDB Server", "MongoDB"], [("mongodb", "mongodb")]),
}

def applies(desc, kws, v, explicit_only=False):
    for kw in kws:
        for m in re.finditer(re.escape(kw), desc):
            w = desc[m.start():m.start() + 90]
            for kind, bound, branch, lower in clauses(w):
                if kind == "all":
                    return not explicit_only
                if explicit_only and not lower:
                    continue
                if branch and v[:len(branch)] != branch:
                    continue
                if lower and cmp(v, lower) < 0:
                    continue
                if kind in ("before", "range") and cmp(v, bound) < 0:
                    return True
                if kind in ("through", "through_range") and cmp(v, bound) <= 0:
                    return True
    return False

matched = collections.defaultdict(set)
seen = set()
for f in report["findings"]:
    if "cpematch" in (f.get("engines") or []) and f.get("product") in TARGETS and f.get("version"):
        ver = re.sub(r"^5\.5\.5-", "", f["version"])
        seen.add((f["product"], ver))
        matched[(f["product"], ver)].update(f.get("cve_ids") or [])

print(f"{'product':22} {'version':9} {'described':>9} {'matched':>8} {'A coarse':>9} {'A explicit':>10} {'B':>4} {'C':>4}")
review = []
for prod, ver in sorted(seen):
    kws, vps = TARGETS[prod]
    v = vt(ver)
    cand = set()
    for kw in kws:
        for cid, desc in db.execute("select cve_id, description from cve where description like ? and coalesce(vuln_status,'') not like 'Rejected%'", ("%" + kw + "%",)):
            if applies(desc, kws, v):
                cand.add(cid)
    cls = collections.Counter()
    for c in sorted(cand - matched[(prod, ver)]):
        total = db.execute("select count(*) from cpe_match where cve_id=?", (c,)).fetchone()[0]
        mine = sum(db.execute("select count(*) from cpe_match where cve_id=? and vendor=? and product=?", (c, a, b)).fetchone()[0] for a, b in vps)
        if not mine:
            cls["B" if total else "C"] += 1
            continue
        desc = db.execute("select description from cve where cve_id=?", (c,)).fetchone()[0]
        if applies(desc, kws, v, explicit_only=True):
            cls["Ax"] += 1
            rng = db.execute("select version_exact,v_start_incl,v_start_excl,v_end_incl,v_end_excl,source from cpe_match where cve_id=? and vendor in (%s) and product in (%s) limit 3" % (",".join("?" * len(vps)), ",".join("?" * len(vps))), (c, *[a for a, _ in vps], *[b for _, b in vps])).fetchall()
            review.append((prod, ver, c, " ".join(desc.split())[:260], rng))
        else:
            cls["A"] += 1
    print(f"{prod[:22]:22} {ver:9} {len(cand):>9} {len(cand & matched[(prod, ver)]):>8} {cls['A']:>9} {cls['Ax']:>10} {cls['B']:>4} {cls['C']:>4}")

if review:
    print("\nExplicit disagreements between the CVE prose and the local ranges (review by hand):")
    for p, v, c, d, r in review:
        print(f"- {p} {v} {c}: {d}\n    local ranges: {r}")
