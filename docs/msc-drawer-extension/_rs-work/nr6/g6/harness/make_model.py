#!/usr/bin/env python3
"""Derives the model of a case from the shipped reference-token-presentation.json (read on stdin, from git HEAD):
only deployment values are set (presentation.to / paths / requiredScopes / deniedFields, R1.values, R2.values, name).
No requirement is added, removed or changed.
usage: git show HEAD:frontend/msc-logger-2/config/reference-token-presentation.json | make_model.py <out.json> <deployment.json>"""
import json, sys
m = json.load(sys.stdin)
d = json.load(open(sys.argv[2]))
m["name"] += " - " + d["name"]
m["presentation"].update(d["presentation"])
for c in m["constraints"]:
    if c["id"] in d.get("values", {}):
        c["values"] = d["values"][c["id"]]
json.dump(m, open(sys.argv[1], "w"), indent=1)
