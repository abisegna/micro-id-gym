"""Concurrent logins: two recorded live runs interleaved by timestamp, checked as one capture.

The second run is shifted in time so that it starts at 25% or at 50% of the duration of the first, and the events of
the two runs are merged by timestamp, as a proxy would log two logins running at the same time. Each pair is either
two conforming runs (expected: no deviation) or a conforming run and a forged-state run whose Client continues
(expected: C3 and C7, in one session only). The runs are those recorded by oracle_eval.py over HTTP.

Usage: python3 evaluation/concurrency.py   (after oracle_eval.py; needs JAVA_HOME)
Writes evaluation/concurrency-results.md and evaluation/concurrency-report.json.
"""
import json, os, subprocess, sys, tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from session_oracle import score, tag

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2')
JAVA = os.path.join(os.environ['JAVA_HOME'], 'bin', 'java')
MODEL = os.path.join(TOOL, 'config', 'reference-oidc-code-confidential.json')


def load(run, login):
    return tag([json.loads(l) for l in open(os.path.join(ROOT, 'runs', run, 'events.jsonl')) if l.strip()], login)


def interleave(a, b, frac):
    t0a, t1a, t0b = a[0]['timestamp'], a[-1]['timestamp'], b[0]['timestamp']
    shift = t0a + int(frac * (t1a - t0a)) - t0b
    tagged = [(e['timestamp'], 0, i, e) for i, e in enumerate(a)]
    tagged += [(e['timestamp'] + shift, 1, i, dict(e, timestamp=e['timestamp'] + shift)) for i, e in enumerate(b)]
    return [e for _, _, _, e in sorted(tagged, key=lambda x: (x[0], x[1], x[2]))]


cases = []
for k in range(1, 6):
    j = k % 5 + 1
    for frac in (0.25, 0.5):
        cases.append((f'conforming-{k} + conforming-{j}', f'oracle-conforming-{k}', f'oracle-conforming-{j}', frac, []))
        cases.append((f'conforming-{k} + csrf-{k}', f'oracle-conforming-{k}', f'oracle-csrf-{k}', frac, ['constraint:C3', 'constraint:C7']))
tmp = tempfile.mkdtemp()
paths, built = [], []
for i, (name, ra, rb, frac, exp) in enumerate(cases):
    p = os.path.join(tmp, f'case-{i}.jsonl')
    evs = interleave(load(ra, 0), load(rb, 1), frac)
    with open(p, 'w') as f:
        for e in evs:
            f.write(json.dumps(e) + '\n')
    paths.append(p); built.append(evs)
out = os.path.join(tmp, 'report.json')
subprocess.run([JAVA, '-cp', os.path.join(TOOL, 'msc-logger-2.jar'), 'eu.fbk.msclogger.conformance.Checker', MODEL] + paths
               + ['--json', out], check=True, stdout=subprocess.DEVNULL)
rep = {r['run']: r for r in json.load(open(out))}
lines = ['# Concurrent logins: two recorded runs interleaved by timestamp', '',
         '| Pair | Start of the second run | Sessions | Expected | Reported | As expected | Events in the expected session | Unbound (no correlator) | In a wrong session |', '|---|---|---|---|---|---|---|---|---|']
report, ok, tot = [], 0, {}
for (name, ra, rb, frac, exp), p, evs in zip(cases, paths, built):
    r = rep[p]
    got = sorted({v['code'] for v in r['violations']})
    good = got == sorted(exp) and r['sessions'] == 2
    ok += good
    sc = score(evs, r['assignment'])
    for k, v in sc.items(): tot[k] = tot.get(k, 0) + v
    report.append(dict(pair=name, start=frac, sessions=r['sessions'], expected=exp, reported=got, ok=good, **sc))
    lines.append(f"| {name} | {int(frac * 100)}% | {r['sessions']} | {', '.join(exp) or 'none'} | {', '.join(got) or 'none'} | {'yes' if good else 'NO'} | {sc['correct']}/{sc['events']} | {sc['unbound']} | {sc['wrong']} |")
lines += ['', f'{ok} of {len(cases)} interleaved captures split into two sessions with exactly the expected deviations; '
          f"events in the expected session: {tot['correct']} of {tot['events']}, unbound (no correlator): {tot['unbound']}, in a wrong session: {tot['wrong']}."]
json.dump(report, open(os.path.join(HERE, 'concurrency-report.json'), 'w'), indent=1)
open(os.path.join(HERE, 'concurrency-results.md'), 'w').write('\n'.join(lines) + '\n')
print(lines[-1])
