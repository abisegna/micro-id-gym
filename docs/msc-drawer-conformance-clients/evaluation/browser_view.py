"""Diagnostic gain of the server-to-server messages on the 75 runs with third-party Clients.

For each run, MSC Checker is applied twice: to the whole trace, with the whole reference model, and to the
browser-visible part of the trace (without the events between Client and AS), with the browser-visible part of the
model (../msc-drawer-conformance-keycloak/evaluation/reference-browser-only.json: T1-T3 and the constraints among them).
The question is whether the report tells if the Client sent a token request, which the log of the Client records:
  - whole trace:  T4 present or missing in the report;
  - browser view: the runs are grouped by their report; a report is conclusive if all the runs that have it agree
    on the token request, and inconclusive if runs with and without a token request share it.

Usage: python3 evaluation/browser_view.py      (after clients_eval.py; needs JAVA_HOME)
Writes evaluation/browser-view.md and evaluation/browser-view.json.
"""
import collections, json, os, subprocess, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2')
JAVA = os.path.join(os.environ['JAVA_HOME'], 'bin', 'java')
BROWSER_MODEL = os.path.join(ROOT, '..', 'msc-drawer-conformance-keycloak', 'evaluation', 'reference-browser-only.json')
BACK = {('Client', 'AS'), ('AS', 'Client')}
IDP = os.environ.get('IDP', 'keycloak')            # IDP=dex: the runs on Dex (runs-dex/, clients-dex-report.json)
RUNS, OUT, SFX = ('runs-dex', 'clients-dex', '-dex') if IDP == 'dex' else ('runs', 'clients', '')
runs = json.load(open(os.path.join(HERE, OUT + '-report.json')))

tmp = tempfile.mkdtemp()
paths = []
for r in runs:
    d = os.path.join(tmp, r['run']); os.makedirs(d)
    with open(os.path.join(d, 'events.jsonl'), 'w') as out:
        for l in open(os.path.join(ROOT, RUNS, r['run'], 'events.jsonl')):
            e = json.loads(l)
            if (e['src'], e['dst']) not in BACK:
                out.write(l)
    paths.append(os.path.join(d, 'events.jsonl'))
rep = os.path.join(tmp, 'report.json')
subprocess.run([JAVA, '-cp', os.path.join(TOOL, 'msc-logger-2.jar'), 'eu.fbk.msclogger.conformance.Checker', BROWSER_MODEL]
               + paths + ['--json', rep], check=True, stdout=subprocess.DEVNULL)
codes = {os.path.basename(os.path.dirname(x['run'])): sorted({v['code'] for v in x['violations']}) for x in json.load(open(rep))}
groups = collections.defaultdict(list)
for r in runs:
    r['browser'] = codes[r['run']]
    r['token_request'] = bool(r['oracle']['token_requests'])
    groups[', '.join(r['browser']) or 'none'].append(r)
for r in runs:
    g = groups[', '.join(r['browser']) or 'none']
    r['browser_conclusive'] = len({x['token_request'] for x in g}) == 1
    r['whole_correct'] = ('missing:T4' in r['checker']) == (not r['token_request'])
json.dump(runs, open(os.path.join(HERE, f'browser-view{SFX}.json'), 'w'), indent=1)

lines = ['# Whole trace vs browser-visible part on the runs with third-party Clients', '',
         'Question: does the report tell whether the Client sent a token request (recorded in the log of the Client)?', '',
         '| Report on the browser-visible part | Runs | with a token request | without | Scenarios | Conclusive |', '|---|---|---|---|---|---|']
for k, g in sorted(groups.items()):
    yes = sum(x['token_request'] for x in g)
    sc = sorted({x['scenario'] for x in g})
    lines.append(f"| {k} | {len(g)} | {yes} | {len(g) - yes} | {'; '.join(sc)} | {'yes' if yes in (0, len(g)) else 'no'} |")
conc = sum(r['browser_conclusive'] for r in runs)
lines += ['', f"- Whole trace: T4 present or missing agrees with the log of the Client in {sum(r['whole_correct'] for r in runs)}/{len(runs)} runs.",
          f"- Browser-visible part: the report is conclusive on the token request in {conc}/{len(runs)} runs and inconclusive in {len(runs) - conc}."]
open(os.path.join(HERE, f'browser-view{SFX}.md'), 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
