"""Holdout evaluation: manual traces, annotated before the checker runs, checked with the frozen checker (a62743d).

Run only once all traces are annotated. The script refuses to run if a trace has no annotation, or if the frozen jar
or model differ from checker/SHA256SUMS. It records the SHA-256 of annotations.csv in the results, so that the
annotations used can be shown to be those written before the check.

Expected findings in annotations.csv: codes separated by ';' (e.g. constraint:C3;constraint:C7), or 'none'.
Usage: python3 evaluate.py   (needs JAVA_HOME)
Writes results.md and results.json.
"""
import csv, hashlib, json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
JAR = os.path.join(HERE, 'checker', 'msc-logger-2-a62743d.jar')
MODEL = os.path.join(HERE, 'checker', 'reference-model.json')
JAVA = os.path.join(os.environ['JAVA_HOME'], 'bin', 'java')


def sha(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest()


for line in open(os.path.join(HERE, 'checker', 'SHA256SUMS')):
    h, name = line.split()
    if sha(os.path.join(HERE, 'checker', name)) != h:
        sys.exit(f'{name} differs from the frozen version')
ann_path = os.path.join(HERE, 'annotations.csv')
ann = {r['id']: r for r in csv.DictReader(open(ann_path))}
traces = sorted(d for d in os.listdir(os.path.join(HERE, 'traces'))
                if os.path.exists(os.path.join(HERE, 'traces', d, 'events.jsonl')))
missing = [t for t in traces if t not in ann or not ann[t]['expected_findings'].strip()]
if missing:
    sys.exit('not annotated: ' + ', '.join(missing))
if not traces:
    sys.exit('no traces')
paths = [os.path.join(HERE, 'traces', t, 'events.jsonl') for t in traces]
out = os.path.join(HERE, 'checker-report.json')
subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', MODEL] + paths + ['--json', out],
               check=True, stdout=subprocess.DEVNULL)
rep = {r['run']: r for r in json.load(open(out))}


def codes(s):
    s = s.strip()
    return set() if s.lower() == 'none' else {c.strip() for c in s.split(';') if c.strip()}


rows, tp, fp, fn, exact, alert_agree, cons_agree = [], 0, 0, 0, 0, 0, 0
per_code = {}
for t, p in zip(traces, paths):
    exp, got = codes(ann[t]['expected_findings']), {v['code'] for v in rep[p]['violations']}
    tp += len(exp & got); fp += len(got - exp); fn += len(exp - got)
    for c in exp | got:
        d = per_code.setdefault(c, [0, 0, 0])
        d[0 if c in exp and c in got else 1 if c in got else 2] += 1
    exact += exp == got
    alert_agree += bool(exp) == bool(got)
    cons = lambda x: {c for c in x if c.startswith('constraint:')}
    cons_agree += cons(exp) == cons(got)
    rows.append(dict(id=t, client=ann[t]['client_settings'], actions=ann[t]['actions'], expected=sorted(exp),
                     reported=sorted(got), sessions=rep[p]['sessions'], exact=exp == got,
                     messages=[v.get('message', '') for v in rep[p]['violations']]))
n = len(traces)
res = dict(checker_jar_sha256=sha(JAR), model_sha256=sha(MODEL), annotations_sha256=sha(ann_path), traces=n,
           exact_match=exact, alert_agreement=alert_agree, constraint_agreement=cons_agree, findings_tp=tp, findings_fp=fp, findings_fn=fn,
           per_code={c: dict(zip(('tp', 'fp', 'fn'), v)) for c, v in sorted(per_code.items())}, rows=rows)
json.dump(res, open(os.path.join(HERE, 'results.json'), 'w'), indent=1)
L = ['# Holdout: manual traces annotated before the check, frozen checker a62743d', '',
     f'annotations.csv SHA-256: `{res["annotations_sha256"]}`', '',
     '| Trace | Client | What was done | Expected | Reported | Match |', '|---|---|---|---|---|---|']
for r in rows:
    L.append(f"| {r['id']} | {r['client'] or 'defaults'} | {r['actions']} | {', '.join(r['expected']) or 'none'} | "
             f"{', '.join(r['reported']) or 'none'} | {'yes' if r['exact'] else 'NO'} |")
L += ['', f'Alert/no-alert agreement: {alert_agree} of {n}; same violated constraints (C1-C7): {cons_agree} of {n}; '
      f'all findings equal to the annotation: {exact} of {n}; '
      f'findings: {tp} expected and reported, {fp} reported but not expected, {fn} expected but not reported.', '',
      '| Finding | Expected and reported | Reported only | Expected only |', '|---|---|---|---|']
L += [f"| {c} | {v['tp']} | {v['fp']} | {v['fn']} |" for c, v in res['per_code'].items()]
open(os.path.join(HERE, 'results.md'), 'w').write('\n'.join(L) + '\n')
print(L[-len(res['per_code']) - 4])
