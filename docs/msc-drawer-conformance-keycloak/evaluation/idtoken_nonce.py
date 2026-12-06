"""ID Token nonce: checks that MSC Checker, with a model that adds C8 (T5.id_token.nonce = T1.nonce), reports an
ID Token that belongs to another login, which the profile of the evaluation (C1-C7) cannot see.

The logger decodes the ID Token before redacting it and records its nonce claim as the field id_token.nonce.
The script records ten conforming logins on the live deployment with this logger, then derives from each of them
two traces: one in which the ID Token is that of another recorded login (redacted value and nonce claim of the
next run), and one in which the ID Token carries no nonce claim. The expected deviations are fixed below, before
MSC Checker runs.

Usage: python3 evaluation/idtoken_nonce.py [--no-record]
Writes evaluation/idtoken-nonce.json and evaluation/idtoken-nonce.md; traces in evaluation/traces/idtoken-nonce/.
"""
import copy, json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2')
JAVA = os.path.join(os.environ.get('JAVA_HOME', '/usr'), 'bin', 'java')
N = 10
EXPECTED = {'conforming': [], 'swapped': ['constraint:C8'], 'no-nonce': ['constraint:C8']}
OUT = os.path.join(HERE, 'traces', 'idtoken-nonce')
os.makedirs(OUT, exist_ok=True)

if '--no-record' not in sys.argv:
    for i in range(1, N + 1):
        subprocess.run(['./run_scenario.sh', f'idn-{i:02d}'], cwd=ROOT, check=True, stdout=subprocess.DEVNULL)

def load(i):
    return [json.loads(l) for l in open(os.path.join(ROOT, 'runs', f'idn-{i:02d}', 'events.jsonl')) if l.strip()]

def token_response(run):
    return next(e for e in run if e['label'] == 'TokenResponse')

runs = [load(i) for i in range(1, N + 1)]
for r in runs:
    assert 'id_token.nonce' in token_response(r)['metadata'], 'the logger did not record the nonce of the ID Token'
traces = {}
for i, base in enumerate(runs):
    other = token_response(runs[(i + 1) % N])['metadata']
    variants = {'conforming': copy.deepcopy(base), 'swapped': copy.deepcopy(base), 'no-nonce': copy.deepcopy(base)}
    md = token_response(variants['swapped'])['metadata']
    md['id_token']['value'] = other['id_token']['value']
    md['id_token.nonce']['value'] = other['id_token.nonce']['value']
    del token_response(variants['no-nonce'])['metadata']['id_token.nonce']
    for kind, run in variants.items():
        path = os.path.join('evaluation', 'traces', 'idtoken-nonce', f'{kind}-{i + 1:02d}.jsonl')
        with open(os.path.join(ROOT, path), 'w') as f:
            f.write(''.join(json.dumps(e) + '\n' for e in run))
        traces[path] = kind

def check(model):
    rep = os.path.join(HERE, 'idtoken-nonce-checker.json')
    subprocess.run([JAVA, '-cp', os.path.join(TOOL, 'msc-logger-2.jar'), 'eu.fbk.msclogger.conformance.Checker',
                    os.path.join(TOOL, 'config', model)] + list(traces) + ['--json', rep],
                   check=True, cwd=ROOT, stdout=subprocess.DEVNULL)
    out = {r['run']: sorted({v['code'] for v in r['violations']}) for r in json.load(open(rep))}
    os.remove(rep)
    return out

with_c8 = check('reference-oidc-code-confidential-nonce.json')
profile = check('reference-oidc-code-confidential.json')
rows = [dict(trace=t, kind=k, expected=EXPECTED[k], with_c8=with_c8[t], profile=profile[t]) for t, k in traces.items()]
json.dump(rows, open(os.path.join(HERE, 'idtoken-nonce.json'), 'w'), indent=1)
lines = ['# ID Token nonce (C8)', '',
         '| Trace | Runs | Expected | Model with C8: as expected | Profile C1-C7: reports |', '|---|---|---|---|---|']
ok = True
for k in EXPECTED:
    rs = [r for r in rows if r['kind'] == k]
    good = sum(r['with_c8'] == r['expected'] for r in rs)
    ok &= good == len(rs)
    seen = sorted({', '.join(r['profile']) or 'none' for r in rs})
    lines.append(f"| {k} | {len(rs)} | {', '.join(EXPECTED[k]) or 'none'} | {good}/{len(rs)} | {'; '.join(seen)} |")
open(os.path.join(HERE, 'idtoken-nonce.md'), 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
sys.exit(0 if ok else 1)
