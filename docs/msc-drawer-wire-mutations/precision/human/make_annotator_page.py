#!/usr/bin/env python3
"""Writes annotator.html into a kit built by make_candidate_kit.py.

The page works offline in any browser and holds the kit's data: for each candidate deviation it shows the event log
of its run as a table (sender, receiver, label, HTTP line, parameters with value and location), the requirement of
the model that the candidate names, and buttons for the label (correct, wrong, undecided) with a reason. Clicking a
value marks every event that carries the same value. Labels are kept in the browser and exported as a CSV with the
columns of labels.csv, which compare_candidates.py reads.

The page shows what the event log records, except the fields "anomalous" and "anomalies": they are the diagnostics of
the logger, and a candidate deviation is judged from the messages and the model, not from another tool's verdict.
The page computes no verdict.

Usage: python3 make_annotator_page.py <kit folder> <annotator id, e.g. H1>
"""
import csv, glob, json, os, sys

kit, who = sys.argv[1], sys.argv[2]
HIDDEN = ('anomalous', 'anomalies')
runs = {}
for f in sorted(glob.glob(os.path.join(kit, 'runs', '*-events.jsonl'))):
    rid = os.path.basename(f).split('-')[0]
    runs[rid] = [{k: v for k, v in json.loads(l).items() if k not in HIDDEN} for l in open(f) if l.strip()]
rows = list(csv.reader(open(os.path.join(kit, 'labels.csv'), newline='')))
header, items = rows[0], [dict(item=r[0], run=r[1], text=r[2]) for r in rows[1:] if r]
model = json.load(open(os.path.join(kit, 'model', 'model.json')))
assert all(i['run'] in runs for i in items), 'a candidate names a run without an event log'
data = json.dumps(dict(who=who, header=header, items=items, runs=runs, model=model), separators=(',', ':'))
data = data.replace('</', '<\\/')
page = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'annotator-template.html')).read()
open(os.path.join(kit, 'annotator.html'), 'w').write(page.replace('/*DATA*/null', data))
print(len(items), 'candidates,', len(runs), 'runs ->', os.path.join(kit, 'annotator.html'))
