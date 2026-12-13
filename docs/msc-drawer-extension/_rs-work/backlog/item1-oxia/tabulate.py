"""Verdicts of the oxia cells, read from the raw checker-report.json of every run. Usage: python3 tabulate.py"""
import json, glob, collections, os
os.chdir(os.path.dirname(os.path.abspath(__file__)))
t = collections.OrderedDict()
for d in sorted(glob.glob('runs/*')):
    v, k, n = d.split('/')[1].rsplit('-', 2)
    r = json.load(open(d + '/checker-report.json'))[0]
    codes = tuple(sorted({x['code'] for x in r['violations']}))
    st = {c['id']: c['status'] for c in r['constraints']}
    ev = [json.loads(l) for l in open(d + '/events.jsonl')]
    assert 'eyJ' not in open(d + '/events.jsonl').read()
    pres = sum(1 for e in ev if 'presented_token.format' in e['metadata'])
    gs = sorted(e['metadata'].get('grpc-status', {}).get('value', 'none') for e in ev if e['status'] == 'received')
    t.setdefault((v, k), []).append((codes, st.get('R1'), st.get('R6'), pres, gs, open(d + '/driver.out').read().split()[0]))
for k, v in t.items():
    print(k, 'runs', len(v), 'codes', dict(collections.Counter(x[0] for x in v)), 'R1', sorted({x[1] for x in v}), 'R6', sorted({x[2] for x in v}),
          'presentations/run', sorted({x[3] for x in v}), 'grpc-status of the responses', v[0][4], 'driver', sorted({x[5] for x in v}))
