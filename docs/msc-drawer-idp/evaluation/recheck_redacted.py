"""IdP side: re-runs the v3 Checker on every case of runs/ (events.jsonl after the redaction of secrets in the run
artifacts) with its model in models/, and compares the per-run violation codes with evaluation/<case>-report.json.
Usage: python3 evaluation/recheck_redacted.py   (JAVA overrides the java binary)"""
import glob, json, os, subprocess, sys, tempfile
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
JAR = os.path.join(ROOT, 'tools', 'msc-logger-v3.jar')
JAVA = os.environ.get('JAVA', 'java')
total = same = 0; diffs = []; missing = []
for rep in sorted(glob.glob(os.path.join(ROOT, 'evaluation', '*-report.json'))):
    case = os.path.basename(rep)[:-len('-report.json')]
    model = os.path.join(ROOT, 'models', case + '.json')
    if not os.path.exists(model):
        missing.append(case); continue
    rows = {r['run']: r for r in json.load(open(rep))}
    runs = [os.path.join(ROOT, 'runs', n, 'events.jsonl') for n in rows]
    missing += [n for n, p in zip(rows, runs) if not os.path.exists(p)]
    runs = [p for p in runs if os.path.exists(p)]
    if not runs: continue
    fd, out = tempfile.mkstemp(suffix='.json'); os.close(fd)
    try:
        subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', model] + runs + ['--json', out],
                       cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
        res = json.load(open(out))
    finally:
        os.remove(out)
    for x in res:
        n = os.path.basename(os.path.dirname(x['run'])); got = sorted({v['code'] for v in x['violations']})
        want = sorted(set(rows[n]['violations']))
        total += 1
        if got == want: same += 1
        else: diffs.append((case, n, want, got))
print(f'IdP runs compared: {total}; identical violation codes: {same}')
for d in diffs: print('DIFF', *d)
if missing: print('not compared (no model or no events):', missing)
sys.exit(1 if diffs else 0)
