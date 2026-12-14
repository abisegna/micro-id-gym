#!/usr/bin/env python3
"""usage: r9cells.py <captures-root>: stored captures with a presentation of kind=other, by the stored status of R9."""
import json, os, sys, collections
root = sys.argv[1]; out = collections.defaultdict(collections.Counter)
for dp, _, fs in os.walk(root):
    if 'events.jsonl' not in fs or 'checker-report.json' not in fs: continue
    other = False
    for line in open(os.path.join(dp, 'events.jsonl')):
        try: m = json.loads(line).get('metadata', {})
        except Exception: continue
        if m.get('presented_token.kind', {}).get('value') == 'other': other = True
    if not other: continue
    try:
        d = json.load(open(os.path.join(dp, 'checker-report.json'))); d = d[0] if isinstance(d, list) else d
        st = {c['id']: c['status'] for c in d.get('constraints', [])}.get('R9', 'no R9')
    except Exception as ex: st = 'unreadable'
    parts = os.path.relpath(dp, root).split(os.sep)
    out[os.sep.join(parts[:-1])][st] += 1
tot = collections.Counter()
for k, v in sorted(out.items()):
    for s, c in v.items(): tot[s] += c
    if any(s in ('pass', 'fail') for s in v): print(dict(v), k)
print('total by stored R9 status:', dict(tot))
