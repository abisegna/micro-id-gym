#!/usr/bin/env python3
"""Per-cell counts of violated requirements, read only from checker-report.json.
usage: verdict.py <runs-dir> [<runs-dir> ...]
A run folder is named <release...>-<conforming|attack...>-<n>; the cell is the name without -<n>."""
import json, os, re, sys, collections
for runs in sys.argv[1:]:
    cells = collections.defaultdict(lambda: [0, collections.Counter()])
    for d in sorted(os.listdir(runs)):
        p = os.path.join(runs, d, "checker-report.json")
        if not os.path.isfile(p):
            continue
        r = json.load(open(p))
        r = r[0] if isinstance(r, list) else r
        codes = {v.get("code") for v in r.get("violations", [])}
        for c in r.get("constraints", []):
            if c.get("status") == "fail":
                codes.add("constraint:" + c["id"])
        cell = re.sub(r"-\d+$", "", d)
        cells[cell][0] += 1
        for c in codes:
            cells[cell][1][c] += 1
    print(runs)
    for cell in sorted(cells):
        n, cnt = cells[cell]
        print("  %-40s n=%d  %s" % (cell, n, ", ".join("%s %d/%d" % (k, v, n) for k, v in sorted(cnt.items())) or "no violation"))
