"""Adversarial cases for the separation of sessions, built from the conforming live runs over HTTP.

Each case combines recorded runs and edits their correlators (state, code, request-response link). Before running
MSC Checker, we fix for every event the group it must be assigned to (session_oracle.py) and the findings that a
correct separation should give. The table reports, per case and over five captures, the events assigned to the
expected group, those assigned to another one, the events left unbound as expected or not, and the findings.

Usage: python3 evaluation/adversarial_sessions.py   (after oracle_eval.py; needs JAVA_HOME)
Writes evaluation/adversarial-sessions.md and evaluation/adversarial-sessions.json.
"""
import copy, json, os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from session_oracle import score, tag

ROOT = os.path.dirname(HERE)
TOOL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2')
JAVA = os.path.join(os.environ['JAVA_HOME'], 'bin', 'java')
MODEL = os.path.join(TOOL, 'config', 'reference-oidc-code-confidential.json')


def load(run, login, expect=None):
    return tag([json.loads(l) for l in open(os.path.join(ROOT, 'runs', run, 'events.jsonl')) if l.strip()], login, expect)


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


def nxt(k, d=1):
    return (k + d - 1) % 5 + 1


def three_concurrent(k):
    return interleave([load(f'oracle-conforming-{nxt(k, i)}', i) for i in range(3)], [0, 0.33, 0.66])


def replayed_state(k):   # the second login reuses the state of the first: a correct separation merges them
    a, b = load(f'oracle-conforming-{k}', 0, 'merged'), load(f'oracle-conforming-{nxt(k)}', 1, 'merged')
    s = first(a, 'AuthRequest')['metadata']['state']['value']
    for e in b:
        if 'state' in e['metadata']: setv(e, 'state', s)
    return a + b


def reused_code(k):
    a = load(f'oracle-conforming-{k}', 0)
    return a + [copy.deepcopy(first(a, 'TokenRequest'))]


def callback_without_correlators(k):   # the callback, and the response to it, cannot be bound to a session
    a, b = load(f'oracle-conforming-{k}', 0), load(f'oracle-conforming-{nxt(k)}', 1)
    cb = first(b, 'Callback'); setv(cb, 'state', None); setv(cb, 'code', None)
    return interleave([a, b], [0, 0.5])


def code_of_another_session(k):
    a, b = load(f'oracle-conforming-{k}', 0), load(f'oracle-conforming-{nxt(k)}', 1)
    setv(first(a, 'Callback'), 'code', first(b, 'Callback')['metadata']['code']['value'])
    return interleave([a, b], [0, 0.5])


def colliding_state(k):   # two concurrent logins with the same state: a correct separation merges them
    a, b = load(f'oracle-conforming-{k}', 0, 'merged'), load(f'oracle-conforming-{nxt(k)}', 1, 'merged')
    s = first(a, 'AuthRequest')['metadata']['state']['value']
    for e in b:
        if 'state' in e['metadata']: setv(e, 'state', s)
    return interleave([a, b], [0, 0.5])


CASES = [  # name, builder, expected sessions, expected findings (None: any non-empty set), expected behaviour
    ('three concurrent conforming logins', three_concurrent, 3, [], 'three sessions, no deviation'),
    ('second login reuses the state of the first', replayed_state, 1, None, 'one session, repeated transitions'),
    ('token request replayed with a redeemed code', reused_code, 1, ['unexpected:duplicate:TokenRequest'], 'a repeated token request'),
    ('callback without state and code, two concurrent logins', callback_without_correlators, 2, None,
     'the callback in the session of its login if no other session is open, otherwise unbound and reported'),
    ('callback with the code of another concurrent login', code_of_another_session, 2, ['constraint:C4', 'constraint:C5'],
     'C4 and C5 in the session of the callback'),
    ('two concurrent logins with the same state', colliding_state, 1, None, 'one session, repeated transitions'),
]

if __name__ == '__main__':
    tmp = tempfile.mkdtemp()
    jobs = []
    for name, build, *_ in CASES:
        for k in range(1, 6):
            p = os.path.join(tmp, f'{len(jobs)}.jsonl')
            evs = build(k)
            with open(p, 'w') as f:
                for e in evs: f.write(json.dumps(e) + '\n')
            jobs.append((name, k, p, evs))
    out = os.path.join(tmp, 'report.json')
    subprocess.run([JAVA, '-cp', os.path.join(TOOL, 'msc-logger-2.jar'), 'eu.fbk.msclogger.conformance.Checker', MODEL]
                   + [j[2] for j in jobs] + ['--json', out], check=True, stdout=subprocess.DEVNULL)
    rep = {r['run']: r for r in json.load(open(out))}
    lines = ['# Adversarial cases for the separation of sessions (five captures each)', '',
             '| Case | Expected | Sessions | Findings | Captures with the expected findings | Events in the expected session | Events unbound (no correlator) | Events in a wrong session |',
             '|---|---|---|---|---|---|---|---|']
    report = []
    for name, build, n_exp, f_exp, ideal in CASES:
        rs = [(rep[p], evs) for nm, k, p, evs in jobs if nm == name]
        tot = {}
        ok = 0
        for r, evs in rs:
            got = sorted({v['code'] for v in r['violations']})
            ok += r['sessions'] == n_exp and (got == f_exp if f_exp is not None else bool(got))
            for key, val in score(evs, r['assignment']).items():
                tot[key] = tot.get(key, 0) + val
        sets = sorted({', '.join(sorted({v['code'] for v in r['violations']})) or 'none' for r, _ in rs})
        sess = sorted({r['sessions'] for r, _ in rs})
        report.append(dict(case=name, expected=ideal, sessions=sess, findings=sets, captures_as_expected=ok, **tot))
        lines.append(f"| {name} | {ideal} | {' / '.join(map(str, sess))} | {' / '.join(sets)} | {ok}/5 | "
                     f"{tot['correct']}/{tot['events']} | {tot['unbound']} | {tot['wrong']} |")
    json.dump(report, open(os.path.join(HERE, 'adversarial-sessions.json'), 'w'), indent=1)
    open(os.path.join(HERE, 'adversarial-sessions.md'), 'w').write('\n'.join(lines) + '\n')
    print('\n'.join(lines))
