"""Verdicts of a case, read from the raw checker-report.json of every run.
Usage: python3 tabulate.py <case dir> <requirement ids, comma separated>"""
import json, glob, collections, os, sys
case, ids = sys.argv[1], sys.argv[2].split(',')
t = collections.OrderedDict()
for d in sorted(glob.glob(os.path.join(case, 'runs', '*'))):
    name = os.path.basename(d)
    cell, n = name.rsplit('-', 1)
    r = json.load(open(os.path.join(d, 'checker-report.json')))[0]
    codes = tuple(sorted({x['code'] for x in r['violations']}))
    st = {}
    for c in r['constraints']:
        if c['id'] in ids:
            st[c['id']] = 'fail' if st.get(c['id']) == 'fail' else c['status']
    drv = ''
    f = os.path.join(d, 'driver-summary.json')
    if os.path.exists(f):
        s = json.load(open(f))
        drv = ' '.join(str(x) for x in s['steps'][-1][:3]) if 'steps' in s else 'driver error'
    t.setdefault(cell, []).append((codes, tuple(st.get(i) for i in ids), drv))
for cell, v in t.items():
    print(cell, '| runs', len(v), '| codes', dict(collections.Counter(x[0] for x in v)), '|', dict(zip(ids, map(lambda k: sorted({x[1][k] for x in v}), range(len(ids))))), '| last step', sorted({x[2] for x in v}))
