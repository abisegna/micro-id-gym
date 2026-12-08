#!/usr/bin/env python3
"""Builds the human-annotation kit from the 125 recorded wire runs (read-only; nothing is regenerated).

Kept inside KEY-DO-NOT-OPEN/ because, with the repository, it reproduces the key.

For each run listed in ../../evaluation/wire-report.json (120 mutated + 5 unchanged), under a random identifier
u001..u125 (random.Random(SEED).shuffle of the sorted run names):
  runs/uNNN/events.jsonl      byte-identical copy of the event log of MSC Logger
  runs/uNNN/browser.log       outcome log of the browser driver, without the lines that name the change applied
                              (lines starting with '(') and without the note ' (callback sent again)'
  runs/uNNN/client-token.log  outcome log of the test Client (token.log; empty file if the Client sent no token request)
Not copied: config.json, mitm.log, proxy.log (no outcome information; config.json names the run folder) and rp.log
(the request line of the Client carries the raw authorization code and state; the outcome it gives is in browser.log).

Also writes: KEY-DO-NOT-OPEN/key.json (id -> run, operator, primary deviations), pass2/reported-items.csv (the items
of the MSC Checker reports, by random id, for pass 2 and scoring), and the empty pass-1 sheets sheet-A.csv, sheet-B.csv.

Usage: python3 KEY-DO-NOT-OPEN/build_kit.py     (from human-annotation/; refuses to overwrite runs/)"""
import csv, hashlib, json, os, random, re, shutil, sys

SEED = 20261209
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(KIT)                       # docs/msc-drawer-wire-mutations
report = json.load(open(os.path.join(ROOT, 'evaluation', 'wire-report.json')))
if os.path.exists(os.path.join(KIT, 'runs')):
    sys.exit('runs/ exists: the kit is already built; delete it explicitly to rebuild')
runs = sorted(r['run'] for r in report)
random.Random(SEED).shuffle(runs)
rid = {r: 'u%03d' % i for i, r in enumerate(runs, 1)}
key = {'seed': SEED, 'note': 'random.Random(seed).shuffle(sorted run names); ids u001.. in shuffled order', 'runs': {}}
for r in report:
    key['runs'][rid[r['run']]] = dict(run=r['run'], operator=r['operator'], primary=r['primary'])
for r in runs:
    src = os.path.join(ROOT, 'runs', r); dst = os.path.join(KIT, 'runs', rid[r]); os.makedirs(dst)
    shutil.copyfile(os.path.join(src, 'events.jsonl'), os.path.join(dst, 'events.jsonl'))
    t = os.path.join(src, 'token.log')
    shutil.copyfile(t, os.path.join(dst, 'client-token.log')) if os.path.exists(t) else open(os.path.join(dst, 'client-token.log'), 'w').close()
    lines = [l.replace(' (callback sent again)', '') for l in open(os.path.join(src, 'browser.log')) if not re.match(r'\s*\(', l)]
    open(os.path.join(dst, 'browser.log'), 'w').writelines(lines)
key['runs'] = dict(sorted(key['runs'].items()))
json.dump(key, open(os.path.join(KIT, 'KEY-DO-NOT-OPEN', 'key.json'), 'w'), indent=1)
with open(os.path.join(KIT, 'pass2', 'reported-items.csv'), 'w', newline='') as f:
    w = csv.writer(f); w.writerow(['run_id', 'deviation_code'])
    for r in sorted(report, key=lambda r: rid[r['run']]):
        for c in r['checker']:
            w.writerow([rid[r['run']], c])
for a in 'AB':
    with open(os.path.join(KIT, 'sheet-%s.csv' % a), 'w', newline='') as f:
        w = csv.writer(f); w.writerow(['run_id', 'deviation_code', 'evidence'])
        for i in sorted(rid.values()):
            w.writerow([i, '', ''])
print(len(runs), 'runs ->', os.path.join(KIT, 'runs'), '; seed', SEED)
