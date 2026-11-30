"""Adversarial cases for the separation of sessions, built from the conforming and forged-state live runs over HTTP.

Each case combines recorded runs and edits their correlators (state, code, request-response link). For each case
we fix, before running the checker, the sessions and the findings that a correct separation should give, and we
report what the checker gives. Five runs per case.

Usage: python3 evaluation/adversarial_sessions.py   (after oracle_eval.py; needs JAVA_HOME)
Writes evaluation/adversarial-sessions.md and evaluation/adversarial-sessions.json.
"""
import copy, json, os, subprocess, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2')
JAVA = os.path.join(os.environ['JAVA_HOME'], 'bin', 'java')
MODEL = os.path.join(TOOL, 'config', 'reference-oidc-code-confidential.json')


def load(run):
    return [json.loads(l) for l in open(os.path.join(ROOT, 'runs', run, 'events.jsonl')) if l.strip()]


def first(run, label):
    return next(e for e in run if e['label'] == label)


def setv(e, k, v):
    if v is None:
        e['metadata'].pop(k, None)
    else:
        e['metadata'][k] = {'value': v, 'location': e['metadata'].get(k, {}).get('location', 'query')}


def interleave(runs, fracs):
    a = runs[0]; t0, t1 = a[0]['timestamp'], a[-1]['timestamp']
    tagged = []
    for n, (r, f) in enumerate(zip(runs, fracs)):
        shift = t0 + int(f * (t1 - t0)) - r[0]['timestamp']
        tagged += [(e['timestamp'] + shift, n, i, dict(e, timestamp=e['timestamp'] + shift)) for i, e in enumerate(r)]
    return [e for *_, e in sorted(tagged, key=lambda x: x[:3])]


def three_concurrent(k):
    runs = [load(f'oracle-conforming-{(k + i - 1) % 5 + 1}') for i in range(3)]
    return interleave(runs, [0, 0.33, 0.66])


def replayed_state(k):
    a, b = load(f'oracle-conforming-{k}'), load(f'oracle-conforming-{k % 5 + 1}')
    s = first(a, 'AuthRequest')['metadata']['state']['value']
    for e in b:
        if 'state' in e['metadata']: setv(e, 'state', s)
    return a + b


def reused_code(k):
    a = load(f'oracle-conforming-{k}')
    return a + [copy.deepcopy(first(a, 'TokenRequest'))]


def callback_without_correlators(k):
    a, b = load(f'oracle-conforming-{k}'), load(f'oracle-conforming-{k % 5 + 1}')
    cb = first(b, 'Callback'); setv(cb, 'state', None); setv(cb, 'code', None)
    return interleave([a, b], [0, 0.5])


def code_of_another_session(k):
    a, b = load(f'oracle-conforming-{k}'), load(f'oracle-conforming-{k % 5 + 1}')
    cb = first(a, 'Callback'); setv(cb, 'code', first(b, 'Callback')['metadata']['code']['value'])
    return interleave([a, b], [0, 0.5])


def colliding_state(k):
    a, b = load(f'oracle-conforming-{k}'), load(f'oracle-conforming-{k % 5 + 1}')
    s = first(a, 'AuthRequest')['metadata']['state']['value']
    for e in b:
        if 'state' in e['metadata']: setv(e, 'state', s)
    return interleave([a, b], [0, 0.5])


CASES = [  # name, builder, sessions expected, findings expected, what a correct separation should give
    ('three concurrent conforming logins', three_concurrent, 3, [], 'three sessions, no deviation'),
    ('second login reuses the state of the first', replayed_state, 1, None,
     'the reuse reported: both logins in one session, repeated transitions'),
    ('token request replayed with a redeemed code', reused_code, 1, ['unexpected:duplicate:TokenRequest'],
     'the replay reported as a repeated token request'),
    ('callback without state and code, two concurrent logins', callback_without_correlators, 2, None,
     'the defect reported (missing fields); the session of the callback cannot be established'),
    ('callback with the code of another concurrent login', code_of_another_session, 2, None,
     'the injected code reported in the session of the callback (C4)'),
    ('two concurrent logins with the same state', colliding_state, 1, None,
     'the collision reported: both logins in one session, repeated transitions'),
]

tmp = tempfile.mkdtemp()
jobs = []
for name, build, *_ in CASES:
    for k in range(1, 6):
        p = os.path.join(tmp, f'{len(jobs)}.jsonl')
        with open(p, 'w') as f:
            for e in build(k): f.write(json.dumps(e) + '\n')
        jobs.append((name, k, p))
out = os.path.join(tmp, 'report.json')
subprocess.run([JAVA, '-cp', os.path.join(TOOL, 'msc-logger-2.jar'), 'eu.fbk.msclogger.conformance.Checker', MODEL]
               + [p for *_, p in jobs] + ['--json', out], check=True, stdout=subprocess.DEVNULL)
rep = {r['run']: r for r in json.load(open(out))}
lines = ['# Adversarial cases for the separation of sessions (five runs each)', '',
         '| Case | Correct separation should give | Sessions | Findings | Runs as expected | Runs with findings in the wrong session |', '|---|---|---|---|---|---|']
report = []
for name, build, n_exp, f_exp, ideal in CASES:
    rs = [rep[p] for nm, k, p in jobs if nm == name]
    sets = sorted({', '.join(sorted({v['code'] for v in r['violations']})) or 'none' for r in rs})
    sess = sorted({r['sessions'] for r in rs})
    ok = sum(1 for r in rs if r['sessions'] == n_exp and (
        sorted({v['code'] for v in r['violations']}) == f_exp if f_exp is not None else bool(r['violations'])))
    if name.startswith('callback with the code'):   # C4 and C5 in the session of the callback, nothing else
        ok = sum(1 for r in rs if r['sessions'] == n_exp and sorted({v['code'] for v in r['violations']}) == ['constraint:C4', 'constraint:C5'])
    # findings attributed to the wrong session: a transition missing in one session and repeated in another
    wrong = sum(1 for r in rs if any(v['code'].startswith('missing:') for v in r['violations'])
                and any(v['code'].startswith('unexpected:duplicate:') for v in r['violations']) and r['sessions'] > 1)
    report.append(dict(case=name, ideal=ideal, sessions=sess, findings=sets, ok=ok, misattributed=wrong))
    lines.append(f"| {name} | {ideal} | {' / '.join(map(str, sess))} | {' / '.join(sets)} | {ok}/5 | {wrong}/5 |")
json.dump(report, open(os.path.join(HERE, 'adversarial-sessions.json'), 'w'), indent=1)
open(os.path.join(HERE, 'adversarial-sessions.md'), 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
