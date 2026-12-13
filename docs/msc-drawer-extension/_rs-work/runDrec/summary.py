"""Summarise a case: per release x scenario, the constraint statuses and violation codes of every run, read from the
checker reports (no value is estimated). Usage: saml_go_summary.py <case_dir> <runs_subdir> <out.json>"""
import glob, json, os, sys
case, sub, out = sys.argv[1], sys.argv[2], sys.argv[3]
cells = {}
for f in sorted(glob.glob(os.path.join(case, sub, '*', 'checker-report.json'))):
    name = os.path.basename(os.path.dirname(f)); rel, scen, n = name.rsplit('-', 2)
    rep = json.load(open(f))
    cells.setdefault(f'{rel}|{scen}', []).append({
        'run': name,
        'codes': sorted(v['code'] for v in rep.get('violations', [])),
        'fails': sorted(c['id'] for c in rep.get('constraints', []) if c.get('status') == 'fail'),
        'status': {c['id']: c.get('status') for c in rep.get('constraints', []) if c['id'].startswith('S')}})
summary = {}
for k, runs in cells.items():
    summary[k] = {'n': len(runs), 'runs_with_any_violation': sum(1 for r in runs if r['codes']),
                  'violation_codes_seen': sorted({c for r in runs for c in r['codes']}),
                  'constraint_fail_count': {c: sum(1 for r in runs if c in r['fails']) for c in sorted({c for r in runs for c in r['fails']})},
                  'constraint_not_evaluable_count': {c: sum(1 for r in runs if r['status'].get(c) == 'not evaluable') for c in ['S20','S21','S22','S23','S24','S25','S26']}}
json.dump({'cells': summary, 'runs': cells}, open(out, 'w'), indent=1)
for k in sorted(summary): print(k, json.dumps(summary[k]))
