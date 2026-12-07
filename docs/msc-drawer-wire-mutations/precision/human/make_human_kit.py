#!/usr/bin/env python3
"""Builds the blind kit of the human annotation: one run per operator (the first of its five scripted repetitions,
whose reports are identical) and one unchanged login, 25 traces, under random identifiers, with the same files and
instructions as the kit of the language-model annotators (../make_kit.py). No operator name and no report of
MSC Checker is in the kit. key-human.json (not part of the kit) maps identifiers to runs.

Usage: python3 make_human_kit.py <output folder>     (one copy per annotator)"""
import json, os, random, re, shutil, sys
HERE = os.path.dirname(os.path.abspath(__file__)); PREC = os.path.dirname(HERE); ROOT = os.path.dirname(PREC)
TOOL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2')
out = sys.argv[1]
rep = json.load(open(os.path.join(ROOT, 'evaluation', 'wire-report.json')))
runs = sorted(r['run'] for r in rep if r['run'].endswith('-1'))
random.Random(20261208).shuffle(runs)
os.makedirs(out, exist_ok=True); key = {}
for i, r in enumerate(runs, 1):
    rid = 'h%02d' % i; key[rid] = r; d = os.path.join(out, rid); os.makedirs(d, exist_ok=True)
    shutil.copy(os.path.join(ROOT, 'runs', r, 'events.jsonl'), d)
    t = os.path.join(ROOT, 'runs', r, 'token.log')
    open(os.path.join(d, 'client-token.log'), 'w').write(open(t).read() if os.path.exists(t) else '')
    lines = [l for l in open(os.path.join(ROOT, 'runs', r, 'browser.log')) if not re.match(r'\s*\(', l)]
    open(os.path.join(d, 'browser.log'), 'w').writelines(lines)
shutil.copy(os.path.join(TOOL, 'config', 'reference-oidc-code-confidential-nonce.json'), os.path.join(out, 'model.json'))
shutil.copy(os.path.join(PREC, 'INSTRUCTIONS.md'), out)
json.dump(key, open(os.path.join(HERE, 'key-human.json'), 'w'), indent=1)
print(len(runs), 'runs ->', out)
