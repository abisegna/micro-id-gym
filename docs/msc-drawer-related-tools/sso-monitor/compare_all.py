"""Comparison of the new SSO-Monitor pairs (those of pairs.json that are not in the first seven cases of RESULTS.md),
with the normalisation and the helpers of compare.py (imported, not changed). Writes comparison-all.json next to this file
and the redacted copies of the new run directories under runs/ (compare.copy_run). The first seven cases and
comparison.json are not touched.
Usage: SSOMON_DIR=<dir with runs/> compare_all.py"""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import compare as C

OLD = ['fastapi-sso', 'authlib-csrf', 'better-auth', 'fastapi-users', 'mattermost', 'vikunja', 'mattermost-front']

if __name__ == '__main__':
    pairs = json.load(open(os.path.join(HERE, 'pairs.json')))
    new = {k: v for k, v in pairs.items() if k not in OLD}
    report = {}
    for case, (aff, fix) in new.items():
        for d_ in (aff, fix):
            C.copy_run(os.path.join(C.SRC, d_), os.path.join(C.DST, d_))
        report[case] = {'affected': aff, 'fixed': fix, 'analyses': {}}
        for a in C.ANALYSES:
            ra, rb = C.load(os.path.join(C.SRC, aff), a), C.load(os.path.join(C.SRC, fix), a)
            if ra is None or rb is None:
                report[case]['analyses'][a] = {'status': 'no result.json', 'affected': ra is not None, 'fixed': rb is not None}; continue
            entry = {'status': 'compared', 'differences': [dict(field=k, affected=x, fixed=y) for k, x, y in C.diff(ra, rb)],
                     'fields_compared': len(dict(C.flat(C.norm(ra))))}
            ha = [C.har_view(os.path.join(C.SRC, aff, a, f)) for f in sorted(os.listdir(os.path.join(C.SRC, aff, a))) if f.endswith('.har')]
            hb = [C.har_view(os.path.join(C.SRC, fix, a, f)) for f in sorted(os.listdir(os.path.join(C.SRC, fix, a))) if f.endswith('.har')]
            ea = sorted(json.dumps(x, sort_keys=True) for h in ha for x in h); eb = sorted(json.dumps(x, sort_keys=True) for h in hb for x in h)
            entry['har_exchanges'] = {'affected': len(ea), 'fixed': len(eb)}
            entry['har_only_affected'] = [json.loads(x) for x in ea if x not in eb]; entry['har_only_fixed'] = [json.loads(x) for x in eb if x not in ea]
            report[case]['analyses'][a] = entry
    json.dump(report, open(os.path.join(HERE, 'comparison-all.json'), 'w'), indent=1)
    for case, r in report.items():
        for a, e in r['analyses'].items():
            print(case, a, e['status'], 'result fields differing:', len(e.get('differences', [])),
                  'HAR exchanges only-affected/only-fixed:', len(e.get('har_only_affected', [])), len(e.get('har_only_fixed', [])))
