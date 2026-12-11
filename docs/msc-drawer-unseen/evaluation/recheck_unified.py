"""Unified MSC Drawer: the Client/SP captures of profile v2 re-checked with the jar frozen for the IdP side (v3).
For every Client/SP case, the v3 Checker runs on the same events.jsonl with the same v2 models; the per-run violation
sets are compared with the v2 reports (evaluation/*-report-v2.json). Output: runs-v2/_unified/.
Usage: python3 evaluation/recheck_unified.py"""
import glob, json, os, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
JAR = os.path.join(ROOT, '..', 'msc-drawer-idp', 'tools', 'msc-logger-v3.jar')
JAVA = os.environ.get('JAVA', 'java')
OUT = os.path.join(ROOT, 'runs-v2', '_unified')
total = same = 0; diffs = []
for rep in sorted(glob.glob(os.path.join(ROOT, 'evaluation', '*-report-v2.json'))):
    slug = os.path.basename(rep)[:-len('-report-v2.json')]
    rows = {r['run']: r for r in json.load(open(rep))}
    runs = [os.path.join('runs-v2', n, 'events.jsonl') for n in rows if os.path.exists(os.path.join(ROOT, 'runs-v2', n, 'events.jsonl'))]
    for prof, sfx in (('strict', ''), ('relaxed', '.relaxed')):
        model = os.path.join(ROOT, 'models-v2', slug + sfx + '.json')
        if not os.path.exists(model):
            if prof == 'relaxed': model = os.path.join(ROOT, 'models-v2', slug + '.json')
            else: continue
        out = os.path.join(OUT, f'{slug}.{prof}.json')
        subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', model] + runs + ['--json', out], cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
        for x in json.load(open(out)):
            n = os.path.basename(os.path.dirname(x['run'])); got = sorted({v['code'] for v in x['violations']})
            total += 1
            if got == sorted(rows[n][prof]): same += 1
            else: diffs.append((n, prof, rows[n][prof], got))
print(f'runs x profiles compared: {total}; identical verdicts: {same}')
for d in diffs: print('DIFF', *d)
json.dump({'compared': total, 'identical': same, 'diffs': diffs}, open(os.path.join(OUT, 'summary.json'), 'w'), indent=1)
