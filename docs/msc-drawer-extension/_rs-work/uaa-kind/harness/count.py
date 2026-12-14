#!/usr/bin/env python3
"""usage: count.py <runs-dir>: per cell, for each requirement, in how many runs it is violated; and the recorded kind."""
import json, os, sys, collections
root = sys.argv[1]
for release in sorted(os.listdir(root)):
    if not os.path.isdir(os.path.join(root, release)): continue
    for cell in ("conforming", "attack"):
        viol = collections.Counter(); status = collections.defaultdict(collections.Counter); kinds = collections.Counter(); http = collections.Counter(); n = 0
        for run in sorted(os.listdir(os.path.join(root, release, cell))):
            d = os.path.join(root, release, cell, run)
            rep = json.load(open(os.path.join(d, "checker-report.json")))
            r = rep[0] if isinstance(rep, list) else rep
            n += 1
            codes = set(v["code"] for v in r.get("violations", []))
            for c in codes: viol[c] += 1
            for q in r.get("constraints", []): status[q["id"]][q["status"]] += 1
            for line in open(os.path.join(d, "events.jsonl")):
                e = json.loads(line); m = e["metadata"]
                if "presented_token.kind" in m:
                    kinds[m["presented_token.kind"]["value"] + "/" + m.get("presented_token.kind_source", {}).get("value", "-")] += 1
                if e["status"] == "received" and e["http"][:3].isdigit(): last = e["http"][:3]
            http[last] += 1
        print(release, cell, "runs=%d" % n, "violated:", dict(sorted(viol.items())) or "none", "| kind/source:", dict(kinds), "| HTTP of the presentation:", dict(http))
        print("    status per requirement:", {k: dict(v) for k, v in sorted(status.items())})
