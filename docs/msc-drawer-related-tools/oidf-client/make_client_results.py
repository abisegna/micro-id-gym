"""Verdict table of the OIDF Suite RP runs on the screening Clients (../oidf-client-results/<case>-<release>/<module>/
info.json, driver.json). Mapping as make_results.py of the development run: the suite's result PASSED/WARNING/SKIPPED/
FAILED/REVIEW -> P/W/S/F/R; no result -> I (the Client never made the request that ends the module).
Prints a Markdown table per case and a summary line; writes ../oidf-client-results/verdicts.json."""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__)); RES = os.path.join(HERE, '..', 'oidf-client-results')
CODE = {'PASSED': 'P', 'WARNING': 'W', 'SKIPPED': 'S', 'FAILED': 'F', 'REVIEW': 'R'}
CASES = [('fastapi-users', '15.0.1', '15.0.2'), ('authlib-cache', '1.6.10', '1.6.11'), ('roadiz', '2.7.17', '2.7.18'),
         ('mattermost', '11.0.3', '11.0.4'), ('nextauth', '4.24.14', '4.24.15'), ('authlib-nonce', '1.8.0', '1.9.0'),
         ('vikunja', '2.3.0', '2.4.0')]


def verdicts(case, rel):
    d = os.path.join(RES, f'{case}-{rel}'.replace('.', '_'))
    if not os.path.exists(os.path.join(d, 'summary.json')): return None
    s = json.load(open(os.path.join(d, 'summary.json')))
    out = {}
    for row in s['rows']:
        info = json.load(open(os.path.join(d, row['module'], 'info.json')))
        out[row['module']] = CODE.get(info.get('result'), 'I')
    return out


allv = {}; lines = []
for case, a, f in (c for c in CASES if len(sys.argv) < 2 or c[0] in sys.argv[1:]):
    va, vf = verdicts(case, a), verdicts(case, f)
    if va is None or vf is None:
        lines.append(f'{case}: not run'); continue
    allv[case] = {a: va, f: vf}
    diff = [m for m in va if va[m] != vf.get(m)]
    lines += [f'### {case} ({a} affected, {f} fixed)', '', f'| Module | {a} | {f} |', '|---|---|---|']
    lines += [f'| {m.replace("oidcc-client-test-", "") or m} | {va[m]} | {vf.get(m, "-")} |' for m in va]
    lines += ['', f'Modules with different verdicts: {", ".join(diff) if diff else "none"} ({len(va)} modules).', '']
print('\n'.join(lines))
json.dump(allv, open(os.path.join(RES, 'verdicts.json'), 'w'), indent=1)
