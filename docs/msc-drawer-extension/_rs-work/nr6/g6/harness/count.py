#!/usr/bin/env python3
"""Counts, from the raw files of a case (runs/<release>/<cell>/<n>/), the runs per cell in which each violation code
appears, the status of every requirement, and the HTTP status of the presentations (driver-summary.json).
usage: count.py <case dir>"""
import collections, glob, json, os, sys
case = sys.argv[1]
for rel in sorted(os.listdir(os.path.join(case, "runs"))):
    for cell in ("conforming", "attack"):
        runs = sorted(glob.glob(os.path.join(case, "runs", rel, cell, "*")))
        codes, status, http, n = collections.Counter(), collections.defaultdict(collections.Counter), collections.Counter(), 0
        for r in runs:
            rep = json.load(open(os.path.join(r, "checker-report.json")))[0]
            n += 1
            for c in sorted({v["code"] for v in rep.get("violations", [])}):
                codes[c] += 1
            for c in rep.get("constraints", []):
                status[c["id"]][c["status"]] += 1
            for s in json.load(open(os.path.join(r, "driver-summary.json")))["steps"]:
                if s[0].startswith(("GET ", "PATCH ", "POST ", "PUT ", "DELETE ")):
                    http[f"{s[0]} -> {s[1]}" + (f" {s[2]}" if len(s) > 2 else "")] += 1
            ev = open(os.path.join(r, "events.jsonl")).read()
            assert "eyJ" not in ev, "a JWT in " + r
        print(f"{rel} {cell}: runs={n}")
        print("   violation codes (runs):", dict(codes) if codes else "none")
        print("   requirements:", "; ".join(f"{k} " + "/".join(f"{s}={c}" for s, c in sorted(v.items())) for k, v in status.items()))
        print("   presentations:", dict(http))
