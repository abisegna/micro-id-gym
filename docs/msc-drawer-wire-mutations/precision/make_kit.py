#!/usr/bin/env python3
"""Builds the blind annotation kit of the precision analysis: for each of the 125 wire runs, the event log of
MSC Logger and the outcome logs of the browser driver and of the test Client, under a random identifier, without
the name of the operator and without the reports of MSC Checker. key.json (not part of the kit) maps identifiers to runs."""
import json, os, random, re, shutil, sys
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
TOOL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2')
out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, 'kit')
runs = sorted(r['run'] for r in json.load(open(os.path.join(ROOT, 'evaluation', 'wire-report.json'))))
random.Random(20261207).shuffle(runs)
os.makedirs(out, exist_ok=True); key = {}
for i, r in enumerate(runs, 1):
    rid = 'r%03d' % i; key[rid] = r; d = os.path.join(out, rid); os.makedirs(d, exist_ok=True)
    shutil.copy(os.path.join(ROOT, 'runs', r, 'events.jsonl'), d)
    t = os.path.join(ROOT, 'runs', r, 'token.log')
    open(os.path.join(d, 'client-token.log'), 'w').write(open(t).read() if os.path.exists(t) else '')
    lines = [l for l in open(os.path.join(ROOT, 'runs', r, 'browser.log')) if not re.match(r'\s*\(', l)]   # drop the line naming the operator
    open(os.path.join(d, 'browser.log'), 'w').writelines(lines)
shutil.copy(os.path.join(TOOL, 'config', 'reference-oidc-code-confidential-nonce.json'), os.path.join(out, 'model.json'))
shutil.copy(os.path.join(HERE, 'INSTRUCTIONS.md'), out)
json.dump(key, open(os.path.join(HERE, 'key.json'), 'w'), indent=1)
print(len(runs), 'runs ->', out)
