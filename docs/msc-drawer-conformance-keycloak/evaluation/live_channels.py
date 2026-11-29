"""Browser-only check of the live runs of oracle_eval.py, next to the full check and the recorded outcome.

For each live run, the back-channel events (Client <-> AS) are removed and the remaining events are checked against
the reference model restricted to what the browser can observe, as in channels_baseline.py. The table pairs, per
scenario, the outcome classified by oracle_eval.py, the findings on the whole trace, and the findings on the
browser-visible part, and states whether the browser-only findings separate the outcomes of the scenarios.

Usage: python3 evaluation/live_channels.py [--tls]   (after oracle_eval.py [--tls])
Writes evaluation/live-channels[-tls].md and evaluation/live-channels[-tls].json.
"""
import collections, copy, json, os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2')
JAVA = os.path.join(os.environ.get('JAVA_HOME', '/usr'), 'bin', 'java')
TLS = '--tls' in sys.argv
SUFFIX = '-tls' if TLS else ''
MODEL = (os.path.join(HERE, 'reference-oidc-code-confidential-tls.json') if TLS
         else os.path.join(TOOL, 'config', 'reference-oidc-code-confidential.json'))
model = json.load(open(MODEL))
BACK = {('Client', 'AS'), ('AS', 'Client')}
BACK_T = {t['id'] for t in model['transitions'] if (t['src'], t['dst']) in BACK}
OUTCOMES = ('token', 'rejected', 'token_failed', 'as_error', 'redirected_to_test_uri')


def refs(c):
    return {v.split('.')[0] for k, v in c.items() if k in ('field', 'other', 'transition', 'target') and isinstance(v, str)}


browser_model = copy.deepcopy(model)
browser_model['transitions'] = [t for t in model['transitions'] if t['id'] not in BACK_T]
browser_model['constraints'] = [c for c in model['constraints'] if not (refs(c) & BACK_T)]
tmp = tempfile.mkdtemp()
bm_path = os.path.join(tmp, 'browser-model.json')
json.dump(browser_model, open(bm_path, 'w'))


def run_checker(model_path, traces):
    out = os.path.join(tmp, 'out.json')
    subprocess.run([JAVA, '-cp', os.path.join(TOOL, 'msc-logger-2.jar'), 'eu.fbk.msclogger.conformance.Checker',
                    model_path] + traces + ['--json', out], check=True, stdout=subprocess.DEVNULL)
    return {r['run']: sorted({v['code'] for v in r['violations']}) for r in json.load(open(out))}


runs = json.load(open(os.path.join(HERE, f'oracle-report{SUFFIX}.json')))
paths = []
for r in runs:
    src = os.path.join(ROOT, 'runs', r['run'], 'events.jsonl')
    dst = os.path.join(tmp, r['run'] + '.jsonl')
    with open(dst, 'w') as out:
        for line in open(src):
            e = json.loads(line)
            if (e['src'], e['dst']) not in BACK:
                out.write(line)
    paths.append(dst)
browser = run_checker(bm_path, paths)
for r, p in zip(runs, paths):
    r['browser'] = browser[p]
    r['outcome'] = ', '.join(k for k in OUTCOMES if r['oracle'][k]) or 'none'
json.dump([dict(run=r['run'], scenario=r['scenario'], outcome=r['outcome'], checker=r['checker'], browser=r['browser'])
           for r in runs], open(os.path.join(HERE, f'live-channels{SUFFIX}.json'), 'w'), indent=1)

lines = ['# Live runs' + (' over HTTPS' if TLS else '') + ': whole trace vs browser-visible part vs recorded outcome', '',
         '| Scenario | Runs | Outcome | Findings, whole trace | Findings, browser-visible part |', '|---|---|---|---|---|']
by = collections.OrderedDict()
for r in runs:
    by.setdefault(r['scenario'], []).append(r)
for sc, rs in by.items():
    f = lambda k: ' / '.join(sorted({', '.join(x[k]) or 'none' for x in rs}))
    lines.append(f"| {sc} | {len(rs)} | {' / '.join(sorted({x['outcome'] for x in rs}))} | {f('checker')} | {f('browser')} |")
for key, name in (('checker', 'whole trace'), ('browser', 'browser-visible part')):
    groups = collections.defaultdict(set)
    for r in runs:
        groups[tuple(r[key])].add(r['outcome'])
    amb = {k: v for k, v in groups.items() if len(v) > 1}
    lines += ['', f'Findings on the {name}: {len(groups)} distinct finding sets; '
              + (f'{len(amb)} of them shared by runs with different outcomes: '
                 + '; '.join(f"[{', '.join(k) or 'none'}] -> {sorted(v)}" for k, v in amb.items())
                 if amb else 'each identifies a single outcome.')]
open(os.path.join(HERE, f'live-channels{SUFFIX}.md'), 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
