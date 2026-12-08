#!/usr/bin/env python3
"""SYNTHETIC — NOT RESULTS. Builds two invented, filled annotation sheets (pass 1 and pass 2 for annotators A and B)
to test score.py and pass2/make_pass2.py. The sheets are generated from the reported items with random omissions,
additions and verdicts (seed 7); they say nothing about the runs or about MSC Checker.

Usage (from human-annotation/): python3 test-synthetic/make_synthetic.py"""
import csv, os, random, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__)); KIT = os.path.dirname(HERE)
BANNER = '# SYNTHETIC — NOT RESULTS: invented test data for score.py, not an annotation\n'
rnd = random.Random(7)
rep = {}
with open(os.path.join(KIT, 'pass2', 'reported-items.csv')) as f:
    for r in csv.DictReader(f): rep.setdefault(r['run_id'], []).append(r['deviation_code'])
runs = sorted(os.listdir(os.path.join(KIT, 'runs')))


def write(path, header, rows):
    with open(path, 'w', newline='', encoding='utf-8') as f:
        f.write(BANNER); w = csv.writer(f); w.writerow(header); w.writerows(rows)


for a, p_omit, p_unsure, p_extra in (('A', 0.08, 0.02, 0.05), ('B', 0.15, 0.04, 0.02)):
    rows = []
    for r in runs:
        codes = rep.get(r, [])
        if not codes: rows.append([r, 'none', 'synthetic']); continue
        for c in codes:
            x = rnd.random()
            if x < p_unsure: rows.append([r, c + '?', 'synthetic: unsure'])
            elif x < p_unsure + p_omit: pass
            else: rows.append([r, c, 'synthetic: ev %d' % rnd.randint(1, 12)])
        if rnd.random() < p_extra: rows.append([r, rnd.choice(['constraint:C2', 'constraint:C8', 'unexpected:Error']), 'synthetic extra'])
    s1 = os.path.join(HERE, 'SYNTHETIC-sheet-%s.csv' % a); p2 = os.path.join(HERE, 'SYNTHETIC-pass2-%s.csv' % a)
    write(s1, ['run_id', 'deviation_code', 'evidence'], rows)
    subprocess.run([sys.executable, os.path.join(KIT, 'pass2', 'make_pass2.py'), s1, p2], check=True)
    with open(p2) as f: items = list(csv.DictReader(f))
    filled = [[i['run_id'], i['deviation_code'], rnd.choices(['real', 'wrong', 'indeterminate'], [0.75, 0.1, 0.15])[0], 'synthetic']
              for i in items]
    write(p2, ['run_id', 'deviation_code', 'verdict', 'evidence'], filled)
    # the banner changes the pass-2 file only; the pass-1 sheet and its hash are untouched
print('synthetic sheets written to', HERE)
