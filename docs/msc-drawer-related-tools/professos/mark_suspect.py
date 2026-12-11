"""Validation pass of the PrOfESSOS runs made under machine load (2026-12-11): in a release's partial.json, the steps that
needed a retry or took longer than LIMIT seconds (duration from the run logs given) are marked 'ERROR suspect', so that
professos_eval.py runs exactly those steps again (new test object, fresh Client) and keeps every other step. The marked
steps and their first results are appended to ../runs/professos/_suspect-reruns.jsonl.
Usage: python3 mark_suspect.py LIMIT LOG [LOG ...] -- RELEASE_DIR [RELEASE_DIR ...]   (RELEASE_DIR e.g. feathers-5.0.41)
MARK_STEPS='CSRF 2,Replay Attack 5' (env) also marks these steps, whatever their timing: used to repeat, on both releases,
the only steps whose verdicts differ between the releases."""
import json, os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__)); RUNS = os.path.join(HERE, '..', 'runs', 'professos')
a = sys.argv[1:]; limit = float(a[0]); i = a.index('--'); logs, rels = a[1:i], a[i + 1:]
slow = {}; named = [x.strip() for x in os.environ.get('MARK_STEPS', '').split(',') if x.strip()]
for lg in logs:
    for l in open(lg):
        m = re.match(r'\s+(\S+) (\S+) (.+): (\S+) \((\d+)s, retries (\d+)', l)
        if m: slow[(f'{m.group(1)}-{m.group(2)}', m.group(3))] = (int(m.group(5)), int(m.group(6)))
out = open(os.path.join(RUNS, '_suspect-reruns.jsonl'), 'a')
for rel in rels:
    p = os.path.join(RUNS, rel, 'partial.json'); part = json.load(open(p)); n = 0
    for step, rec in part.items():
        dur, tries = slow.get((rel, step), (0, rec.get('retries', 0)))
        why = 'named' if step in named else 'retry' if rec.get('retries', 0) > 0 else 'slow' if dur > limit else 'error' if rec['result'].startswith('ERROR') else ''
        if why:
            out.write(json.dumps({'release': rel, 'step': step, 'first_result': rec['result'], 'duration_s': dur, 'retries': rec.get('retries', 0), 'why': why}) + '\n')
            rec['result'] = 'ERROR suspect (rerun)'; n += 1
    json.dump(part, open(p, 'w'), indent=1)
    print(rel, 'marked', n)
