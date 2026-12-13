#!/usr/bin/env python3
"""Counts, per release and cell, the violation codes in the raw checker-report.json files. usage: count.py <case-dir>"""
import json, os, sys, collections
base = os.path.join(sys.argv[1], 'runs')
for rel in sorted(os.listdir(base)):
    for cell in ('conforming', 'attack'):
        d = os.path.join(base, rel, cell)
        runs = sorted(os.listdir(d))
        codes, status, pres, nopres = collections.Counter(), collections.Counter(), 0, 0
        for r in runs:
            rep = json.load(open(os.path.join(d, r, 'checker-report.json')))[0]
            for c in sorted({v['code'] for v in rep['violations']}): codes[c] += 1
            status[open(os.path.join(d, r, 'http-status.txt')).read().strip()] += 1
            ev = [json.loads(l) for l in open(os.path.join(d, r, 'events.jsonl')) if l.strip()]
            if any('presented_token' in json.dumps(e) for e in ev): pres += 1
        print(f"{rel} {cell}: runs={len(runs)} with_presentation={pres} http={dict(status)} violations(runs)={dict(sorted(codes.items())) or 'none'}")
