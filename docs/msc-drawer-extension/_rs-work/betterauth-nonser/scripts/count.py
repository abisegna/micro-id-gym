#!/usr/bin/env python3
"""Counts per requirement from the raw checker-report.json of every run folder.
usage: count.py <runs dir>   -> JSON on stdout: per proxy mode, per cell, per requirement the number
of runs in which it fails, and the tokens issued per run (driver-summary.json)."""
import collections, glob, json, os, re, sys

runs = sys.argv[1]
out = {}
for pm in sorted(os.listdir(runs)):
    cells = collections.OrderedDict()
    for d in sorted(glob.glob(os.path.join(runs, pm, "*"))):
        m = re.match(r"(affected|fixed)-[a-z](\d+)-(attack|conforming)-\d+$", os.path.basename(d))
        if not m:
            continue
        cell = cells.setdefault("%s %s" % (m.group(1), m.group(3)), {"runs": 0, "fail": collections.Counter(),
                                "not_evaluable": collections.Counter(), "unexpected": collections.Counter(), "tokens_issued": [], "conforms": 0})
        rep = json.load(open(os.path.join(d, "checker-report.json")))[0]
        drv = json.load(open(os.path.join(d, "driver-summary.json")))
        cell["runs"] += 1
        cell["conforms"] += 1 if rep["conforms"] else 0
        cell["tokens_issued"].append(drv["tokens_issued"])
        for c in rep["constraints"]:
            if c["status"] == "fail": cell["fail"][c["id"]] += 1
            elif c["status"] == "not evaluable": cell["not_evaluable"][c["id"]] += 1
            else: cell["fail"].setdefault(c["id"], 0)
        for code in sorted({v["code"] for v in rep.get("violations", []) if not v["code"].startswith("constraint:")}):
            cell["unexpected"][code] += 1
    out[pm] = cells
json.dump(out, sys.stdout, indent=1)
print()
