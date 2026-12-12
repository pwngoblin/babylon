#!/usr/bin/env python3
"""Recompute the overall progress from docs/roadmap/PROGRESS.md and rewrite the README bar.

Usage: python3 -I scripts/progress.py          rewrite README.md and PROGRESS.md
       python3 -I scripts/progress.py --check  exit 1 if they are out of date
"""
import re, sys, pathlib

root = pathlib.Path(__file__).resolve().parent.parent
prog = root / "docs/roadmap/PROGRESS.md"
readme = root / "README.md"

text = prog.read_text()
rows = []
for line in text.splitlines():
    cells = [c.strip() for c in line.strip().strip("|").split("|")]
    if len(cells) >= 4 and cells[1].isdigit() and cells[2].isdigit():
        rows.append((cells[0], int(cells[1]), int(cells[2])))
weight = sum(w for _, w, _ in rows)
if weight != 100 or not rows or any(not 0 <= d <= 100 for _, _, d in rows):
    sys.exit(f"weights must sum to 100 and scores be 0-100 (weights sum to {weight})")
pct = round(sum(w * d for _, w, d in rows) / 100)
bar = "█" * (pct // 5) + "░" * (20 - pct // 5)

def swap(src, start, end, body):
    pat = re.compile(re.escape(start) + r".*?" + re.escape(end), re.S)
    if not pat.search(src):
        sys.exit(f"marker {start} missing")
    return pat.sub(lambda _: f"{start}\n{body}\n{end}", src, count=1)

new_prog = swap(text, "<!-- progress:total -->", "<!-- progress:total-end -->", f"**Total: {pct}%**")
block = (f"**Progress toward a Nessus-class scanner: {pct}%**  \n`{bar}` {pct}%  \n"
         f"How much of Nessus Babylon could replace today: our own strict estimate, capped by what is measured and by breadth against Nessus; see [how it is scored](docs/roadmap/PROGRESS.md).")
old_readme = readme.read_text()
new_readme = swap(old_readme, "<!-- progress:start -->", "<!-- progress:end -->", block)

if "--check" in sys.argv:
    if new_prog != text or new_readme != old_readme:
        sys.exit("progress bar is out of date: run python3 -I scripts/progress.py")
    print(f"progress {pct}% up to date")
else:
    prog.write_text(new_prog)
    readme.write_text(new_readme)
    print(f"progress {pct}%")
