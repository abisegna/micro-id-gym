"""Replays the 25 saved Dex runs with the model whose digest is recorded in model.sha256.

results.md, written when the runs were made, prints a model digest (ac65e3c35e1c2cb7...) that differs from the one in
model.sha256 (3ab25f57849b92b2...), which evaluate.py now verifies; the repository does not record which content the
first digest was computed on. This script does not run Dex again: it verifies the digest of reference-model-frozen.json
against model.sha256, checks the saved events of every run with it, and compares the result with expected.json and
with report.json, the deviations recorded at the time of the runs.

Usage: python3 replay_frozen.py   (needs JAVA_HOME). Writes replay-frozen-model.md.
"""
import hashlib, json, os, subprocess, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, '..', '..', 'frontend', 'msc-logger-2')
MODEL = os.path.join(HERE, 'reference-model-frozen.json')
JAVA = os.path.join(os.environ['JAVA_HOME'], 'bin', 'java')
frozen = open(os.path.join(HERE, 'model.sha256')).read().split()[0]
m = json.load(open(MODEL)); m.pop('notes', None); m.pop('name', None)
digest = hashlib.sha256(json.dumps(m, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
assert digest == frozen, 'reference-model-frozen.json does not match model.sha256'
exp = {k: sorted(v['expected']) for k, v in json.load(open(os.path.join(HERE, 'expected.json'))).items() if not k.startswith('_')}
recorded = json.load(open(os.path.join(HERE, 'report.json')))
lines = ['# Replay of the saved Dex runs with the model of model.sha256', '',
         f'Model SHA-256 {digest} (verified against model.sha256). The runs are not repeated; their saved events are checked again.', '',
         '| Run | Expected | Replayed | Recorded at the time of the runs | Replayed = expected | Replayed = recorded |', '|---|---|---|---|---|---|']
ok_exp = ok_rec = 0
for run in sorted(recorded):
    out = os.path.join(tempfile.mkdtemp(), 'check.json')
    subprocess.run([JAVA, '-cp', os.path.join(TOOL, 'msc-logger-2.jar'), 'eu.fbk.msclogger.conformance.Checker', MODEL,
                    os.path.join('runs', run, 'events.jsonl'), '--json', out], capture_output=True, cwd=HERE, check=True)
    got = sorted({v['code'] for v in json.load(open(out))[0]['violations']})
    e = exp[run.rsplit('-', 1)[0]]; r = sorted(recorded[run])
    ok_exp += got == e; ok_rec += got == r
    lines.append(f"| {run} | {', '.join(e) or 'none'} | {', '.join(got) or 'none'} | {', '.join(r) or 'none'} | {'yes' if got == e else 'NO'} | {'yes' if got == r else 'NO'} |")
lines += ['', f'Replayed deviations equal to the expected ones in {ok_exp} of {len(recorded)} runs, and to those recorded at the time of the runs in {ok_rec} of {len(recorded)}.']
open(os.path.join(HERE, 'replay-frozen-model.md'), 'w').write('\n'.join(lines) + '\n')
print(lines[-1])
