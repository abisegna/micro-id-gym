"""Lists every stored report of MSC Checker in which M1 can change the outcome: a session whose C3 is
'not evaluable' because a transition was not observed, while T1 is reported missing and T3 is not."""
import glob, json, os, sys
DOCS = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
hits, n_reports, n_files = [], 0, 0
for f in sorted(glob.glob(os.path.join(DOCS, '**', '*.json'), recursive=True)):
    if 'msc-drawer-full-coverage' in f: continue
    try: data = json.load(open(f))
    except Exception: continue
    if not (isinstance(data, list) and data and isinstance(data[0], dict) and 'violations' in data[0] and 'constraints' in data[0]): continue
    n_files += 1
    for r in data:
        n_reports += 1
        codes = [v['code'] for v in r['violations']]
        msgs = [v.get('message', '') for v in r['violations']]
        for c in r['constraints']:
            if c.get('id') != 'C3' or c.get('status') != 'not evaluable': continue
            s = c.get('session')
            pre = f'session {s}: ' if s else ''
            def has(code): return any(cd == code and (not s or m.startswith(pre)) for cd, m in zip(codes, msgs))
            if has('missing:T1') and not has('missing:T3'):
                hits.append(dict(file=os.path.relpath(f, DOCS), run=r['run'], session=s,
                                 T4=not has('missing:T4'), codes=sorted(set(codes))))
print(f'{n_files} report files, {n_reports} reports; sessions where M1 can change C3: {len(hits)}')
for h in hits: print(json.dumps(h))
