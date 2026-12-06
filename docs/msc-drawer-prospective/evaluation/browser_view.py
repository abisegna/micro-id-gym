"""Browser-visible part of the 80 runs of the prospective test. Analysis added AFTER the runs: it is not one of the
hypotheses fixed in README.md and uses the recorded runs unchanged.

MSC Checker (the frozen jar) is applied to the events of each run without those between Client and IdP, with the
browser-visible part of the model (../msc-drawer-conformance-keycloak/evaluation/reference-browser-only.json, only
the redirection URI of the Client replaced). The runs are grouped by this report: a report is conclusive on the
token request if all the runs that have it agree, in the event log of the IdP, on whether a code-to-token event
occurred.

Usage: python3 evaluation/browser_view.py      (after prospective_eval.py; needs JAVA_HOME)
"""
import collections, json, os, subprocess, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2')
JAVA = os.path.join(os.environ['JAVA_HOME'], 'bin', 'java')
BROWSER_MODEL = os.path.join(ROOT, '..', 'msc-drawer-conformance-keycloak', 'evaluation', 'reference-browser-only.json')
CB = {'hedgedoc': 'http://localhost:3000/auth/oauth2/callback', 'vouch-proxy': 'http://localhost:9090/auth',
      'gatekeeper': 'http://localhost:3003/oauth/callback', 'traefik-forward-auth': 'http://localhost:4181/_oauth'}
BACK = {('Client', 'AS'), ('AS', 'Client')}
runs = json.load(open(os.path.join(HERE, 'prospective-report.json')))
tmp = tempfile.mkdtemp()
codes = {}
for name, cb in CB.items():
    model = os.path.join(tmp, name + '.json')
    open(model, 'w').write(open(BROWSER_MODEL).read().replace('http://localhost:5050/cb', cb))
    paths = []
    for r in runs:
        if r['client'] != name:
            continue
        d = os.path.join(tmp, r['run']); os.makedirs(d)
        with open(os.path.join(d, 'events.jsonl'), 'w') as out:
            for l in open(os.path.join(ROOT, 'runs', r['run'], 'events.jsonl')):
                e = json.loads(l)
                if (e['src'], e['dst']) not in BACK:
                    out.write(l)
        paths.append(os.path.join(d, 'events.jsonl'))
    rep = os.path.join(tmp, name + '-report.json')
    subprocess.run([JAVA, '-cp', os.path.join(TOOL, 'msc-logger-2.jar'), 'eu.fbk.msclogger.conformance.Checker', model]
                   + paths + ['--json', rep], check=True, stdout=subprocess.DEVNULL)
    for x in json.load(open(rep)):
        codes[os.path.basename(os.path.dirname(x['run']))] = sorted({v['code'] for v in x['violations']})
groups = collections.defaultdict(list)
for r in runs:
    r['browser'] = codes[r['run']]
    r['token_request'] = bool(r['idp_events'])
    groups[', '.join(r['browser']) or 'none'].append(r)
json.dump([dict(run=r['run'], client=r['client'], scenario=r['scenario'], browser=r['browser'], token_request=r['token_request'],
                callback_response=r['callback_response'].split(' -> ')[0]) for r in runs],
          open(os.path.join(HERE, 'browser-view.json'), 'w'), indent=1)
lines = ['# Prospective test: report on the browser-visible part of the 80 runs (analysis added after the runs)', '',
         'Token request: a code-to-token event in the event log of the IdP.', '',
         '| Report on the browser-visible part | Runs | with a token request | without | Client and scenario | Conclusive |', '|---|---|---|---|---|---|']
for k, g in sorted(groups.items()):
    yes = sum(x['token_request'] for x in g)
    sc = sorted({x['client'] + ' ' + x['scenario'] + (' (token request)' if x['token_request'] else '') for x in g})
    lines.append(f"| {k} | {len(g)} | {yes} | {len(g) - yes} | {'; '.join(sc)} | {'yes' if yes in (0, len(g)) else 'no'} |")
conc = sum(len({x['token_request'] for x in groups[', '.join(r['browser']) or 'none']}) == 1 for r in runs)
lines += ['', f'- The report on the browser-visible part is conclusive on the token request in {conc}/{len(runs)} runs.']
open(os.path.join(HERE, 'browser-view.md'), 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
