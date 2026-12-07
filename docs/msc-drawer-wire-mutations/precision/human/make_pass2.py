#!/usr/bin/env python3
"""Pass 2 of the human annotation: for an annotator's pass-1 file, lists the items of the reports of MSC Checker
(those of the 25 runs, from ../../evaluation/wire-report.json) that the annotator did not list, for a verdict
real / wrong / indeterminate. Items marked with '?' in pass 1 count as not listed.

Usage: python3 make_pass2.py annotations-H1.csv pass2-H1.csv"""
import csv, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(os.path.dirname(HERE))
key = json.load(open(os.path.join(HERE, 'key-human.json'))); inv = {v: k for k, v in key.items()}
rep = {r['run']: r['checker'] for r in json.load(open(os.path.join(ROOT, 'evaluation', 'wire-report.json')))}
listed = {(row['run'], row['code'].strip()) for row in csv.DictReader(open(sys.argv[1]))}
with open(sys.argv[2], 'w', newline='') as f:
    w = csv.writer(f); w.writerow(['run', 'code', 'verdict', 'evidence'])
    for rid in sorted(key):
        for code in rep[key[rid]]:
            if (rid, code) not in listed:
                w.writerow([rid, code, '', ''])
print('pass-2 items written to', sys.argv[2])
