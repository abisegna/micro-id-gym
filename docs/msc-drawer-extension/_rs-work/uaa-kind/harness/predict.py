#!/usr/bin/env python3
"""usage: predict.py <regress-dir> <captures-root>
1. sanity of the replay reports; 2. which stored presentations recorded kind=other carry a tag that an earlier
event of the same capture recorded under another field (the only stored evidence of an issuance role)."""
import json, glob, collections, os, re, sys
reg, root = sys.argv[1:3]
n = set()
for f in glob.glob(reg + '/m*-cand.json'): n.add(len(json.load(open(f))))
print('runs per report', n)
allf = [os.path.join(dp, f) for dp, _, fs in os.walk(root) for f in fs if f == 'events.jsonl']
print('events.jsonl under the root', len(allf))
tot = other = match = 0; kinds = collections.Counter(); hits = collections.Counter(); caps_other = set(); caps_hit = {}
for f in allf:
    seen = {}
    for line in open(f):
        try: e = json.loads(line)
        except Exception: continue
        m = e.get('metadata', {})
        if 'presented_token.kind' in m:
            tot += 1; k = m['presented_token.kind']['value']; kinds[k] += 1
            if k == 'other':
                other += 1; caps_other.add(f)
                t = m.get('presented_token', {}).get('value')
                if t in seen: match += 1; hits[seen[t]] += 1; caps_hit.setdefault(f, set()).add(seen[t])
        for k, v in m.items():
            if not k.startswith('presented_token') and isinstance(v.get('value'), str) and v['value'].startswith('redacted:'): seen.setdefault(v['value'], k)
print('presentations with a kind field', tot, dict(kinds)); print('kind=other', other, 'in captures', len(caps_other))
print('of which the tag equals an earlier recorded field', match, dict(hits), 'captures', len(caps_hit))
groups = collections.Counter()
for f, v in caps_hit.items(): groups[(os.path.dirname(os.path.dirname(f)), tuple(sorted(v)))] += 1
for g, c in sorted(groups.items()): print(c, g)
og = collections.Counter()
for f in caps_other: og['/'.join(f.split('/')[2:5])] += 1
print('captures with kind=other by area:'); [print(' ', c, g) for g, c in sorted(og.items())]
