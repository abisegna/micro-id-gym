#!/usr/bin/env python3
"""usage: summarize.py <case dir> <jar> <requirement id>[,id...]  -> writes <case dir>/result.json from raw checker-report.json files.
Run folders are named <release label>-<conforming|attack>-<n>."""
import collections, glob, hashlib, json, os, sys
case, jar, ids = sys.argv[1], sys.argv[2], sys.argv[3].split(",")
out = {"jar_sha256": hashlib.sha256(open(jar, "rb").read()).hexdigest(), "requirements": ids, "cells": {}}
for d in sorted(glob.glob(os.path.join(case, "runs", "*-*-*"))):
    f = os.path.join(d, "checker-report.json")
    if not os.path.isfile(f):
        continue
    label, mode, n = os.path.basename(d).rsplit("-", 2)
    rep = json.load(open(f))[0]
    cell = out["cells"].setdefault(f"{label}-{mode}", {"runs": 0, "violated": collections.Counter(), "codes": collections.Counter()})
    cell["runs"] += 1
    st = {c["id"]: c["status"] for c in rep["constraints"]}
    for i in ids:
        if st.get(i) == "fail":
            cell["violated"][i] += 1
    for c in sorted({v["code"] for v in rep.get("violations", [])}):
        cell["codes"][c] += 1
json.dump(out, open(os.path.join(case, "result.json"), "w"), indent=1, sort_keys=True)
for k, v in out["cells"].items():
    print(k, v["runs"], dict(v["violated"]), dict(v["codes"]))
