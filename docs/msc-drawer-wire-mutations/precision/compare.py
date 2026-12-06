#!/usr/bin/env python3
"""Classifies the items of the 120 reports (see README.md) and writes precision-results.md and .json."""
import collections, csv, json, os
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
key = json.load(open(os.path.join(HERE, 'key.json'))); rid = {v: k for k, v in key.items()}
report = [r for r in json.load(open(os.path.join(ROOT, 'evaluation', 'wire-report.json')))]
def load(name, col):
    d = collections.defaultdict(dict)
    p = os.path.join(HERE, name)
    if not os.path.exists(p): return d
    for row in csv.DictReader(open(p, encoding='utf-8')):
        d[row['run'].strip()][row['code'].strip()] = (row.get(col) or '').strip()
    return d
ann = {a: load('annotations-%s.csv' % a, 'evidence') for a in 'AB'}
adj = {a: load('adjudication-%s.csv' % a, 'verdict') for a in 'AB'}
def verdict(a, run, code):
    if code in ann[a][run]: return 'listed'
    return adj[a][run].get(code, 'unanswered')
items = []; extra = {a: collections.Counter() for a in 'AB'}
for r in report:
    run = rid[r['run']]
    for code in r['checker']:
        va, vb = verdict('A', run, code), verdict('B', run, code)
        ok = lambda v: v in ('listed', 'real')
        if code in r['primary']: cat = 'primary'
        elif ok(va) and ok(vb): cat = 'consequence'
        elif va == 'wrong' and vb == 'wrong': cat = 'wrong'
        else: cat = 'indeterminate'
        items.append(dict(operator=r['operator'], run=r['run'], code=code, A=va, B=vb, category=cat))
    for a in 'AB':
        for code in ann[a][run]:
            if code != 'none' and not code.endswith('?') and code not in r['checker']: extra[a][(r['operator'], code)] += 1
mut = [i for i in items if i['operator'] != 'none']
cat = collections.Counter(i['category'] for i in mut)
byrun = collections.defaultdict(list)
for i in mut: byrun[i['run']].append(i)
runs_mut = [r for r in report if r['operator'] != 'none']
wrong_reports = sum(1 for r in runs_mut if any(i['category'] == 'wrong' for i in byrun[r['run']]))
ind_reports = sum(1 for r in runs_mut if any(i['category'] == 'indeterminate' for i in byrun[r['run']]))
ops = collections.defaultdict(list)
for r in runs_mut: ops[r['operator']].append(r)
good_ops = [o for o, rs in ops.items() if all(x['primary_reported'] and not any(i['category'] == 'wrong' for i in byrun[x['run']]) for x in rs)]
clean_ops = [o for o in good_ops if not any(i['category'] == 'indeterminate' for x in ops[o] for i in byrun[x['run']])]
p1 = collections.Counter(('both' if i['A'] == 'listed' and i['B'] == 'listed' else 'one' if 'listed' in (i['A'], i['B']) else 'neither') for i in mut)
res = dict(items=len(mut), categories=dict(cat), reports=len(runs_mut), reports_with_wrong=wrong_reports, reports_with_indeterminate=ind_reports,
           operators=len(ops), operators_primary_and_no_wrong=len(good_ops), operators_also_no_indeterminate=len(clean_ops),
           pass1_agreement=dict(p1), not_reported_by_checker={a: {'%s %s' % k: n for k, n in sorted(extra[a].items())} for a in 'AB'},
           unchanged_logins={a: sum(1 for r in report if r['operator'] == 'none' and set(ann[a][rid[r['run']]]) <= {'none'}) for a in 'AB'},
           non_agreed=[i for i in mut if i['category'] in ('wrong', 'indeterminate')])
json.dump(res, open(os.path.join(HERE, 'precision-results.json'), 'w'), indent=1)
L = ['# Precision of the reports on the wire runs', '',
     '- reported items in the %d mutated runs: %d' % (len(runs_mut), len(mut))]
for c in ('primary', 'consequence', 'wrong', 'indeterminate'): L.append('  - %s: %d' % (c, cat.get(c, 0)))
L += ['- reports with at least one wrong item: %d of %d' % (wrong_reports, len(runs_mut)),
      '- reports with at least one indeterminate item: %d of %d' % (ind_reports, len(runs_mut)),
      '- operators with the primary deviations in every report and no wrong item: %d of %d (%d also without indeterminate items)' % (len(good_ops), len(ops), len(clean_ops)),
      '- pass 1, reported items listed by both annotators / by one / by neither: %d / %d / %d' % (p1['both'], p1['one'], p1['neither']),
      '- unchanged logins annotated as conforming: A %d of 5, B %d of 5' % (res['unchanged_logins']['A'], res['unchanged_logins']['B']), '',
      '## Items not classified as primary or consequence', '', '| operator | code | runs | A | B | category |', '|---|---|---|---|---|---|']
g = collections.Counter((i['operator'], i['code'], i['A'], i['B'], i['category']) for i in res['non_agreed'])
for (o, c, a, b, k), n in sorted(g.items()): L.append('| %s | %s | %d | %s | %s | %s |' % (o, c, n, a, b, k))
L += ['', '## Deviations listed by an annotator and not reported by MSC Checker', '', '| annotator | operator | code | runs |', '|---|---|---|---|']
for a in 'AB':
    for (o, c), n in sorted(extra[a].items()): L.append('| %s | %s | %s | %d |' % (a, o, c, n))
open(os.path.join(HERE, 'precision-results.md'), 'w').write('\n'.join(L) + '\n')
print('\n'.join(L[:12]))
