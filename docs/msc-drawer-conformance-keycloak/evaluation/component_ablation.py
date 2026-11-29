"""Expected deviations of the profile by the rule of the checker that reports them, and by the channels they need.

Each expected deviation in channels-ledger.json (written by channels_baseline.py) is reported by exactly one rule of
the checker, identified by its code: removing that rule removes exactly these reports. The table counts, for each rule,
the expected deviations, those that need evidence from the back channel, and those that the single-message baseline
also reports. The coverage controls inside the ID Token are not deviations of the profile and are left out.

Usage: python3 evaluation/component_ablation.py   (after channels_baseline.py)
Writes evaluation/component-ablation.md.
"""
import collections, json, os

HERE = os.path.dirname(os.path.abspath(__file__))
rows = [r for r in json.load(open(os.path.join(HERE, 'channels-ledger.json'))) if 'ID Token' not in r['evidence']]

RULES = collections.OrderedDict([
    ('completeness', 'Completeness: missing transition'),
    ('order', 'Order preservation'),
    ('unauthorized', 'Absence of unauthorized transitions: repeated, Error, anomalous'),
    ('single', 'Single-event constraint (C1)'),
    ('cross', 'Cross-event constraints (C2--C6)'),
    ('conditional', 'Conditional absence (C7)'),
    ('message', 'Field checks on a single message: value, presence, location, relevance criteria'),
])


def rule(code):
    kind = code.split(':')[0]
    if kind == 'missing':
        return 'completeness'
    if kind == 'order':
        return 'order'
    if kind == 'unexpected':
        return 'unauthorized'
    if kind == 'constraint':
        c = code.split(':')[1]
        return 'single' if c == 'C1' else 'conditional' if c == 'C7' else 'cross'
    return 'message'


by = collections.OrderedDict((k, collections.Counter()) for k in RULES)
for r in rows:
    by[rule(r['code'])].update(n=1, back=r['evidence'] != 'browser only', baseline=r['baseline'],
                               browser=r['browser'])
lines = ['# Expected deviations by the rule of the checker that reports them', '',
         '| Rule | Expected deviations | Needing the back channel | Reported on the browser-visible part | Also reported by the single-message baseline |',
         '|---|---|---|---|---|']
tot = collections.Counter()
for k, c in by.items():
    tot += c
    lines.append(f"| {RULES[k]} | {c['n']} | {c['back']} | {c['browser']} | {c['baseline']} |")
lines.append(f"| **All** | {tot['n']} | {tot['back']} | {tot['browser']} | {tot['baseline']} |")
open(os.path.join(HERE, 'component-ablation.md'), 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
