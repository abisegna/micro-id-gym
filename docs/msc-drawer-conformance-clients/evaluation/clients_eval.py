"""Live scenarios on Keycloak 26 with Clients built on three OIDC libraries developed by others, checked against the
unchanged reference model and the unchanged configuration of Phases 1 and 2 of the Keycloak evaluation.

The outcome of each run is read from the log of the Client (clients/common.py), which records the token requests
that the library sent and whether the callback handler completed or raised; MSC Checker is not involved in it.
The expected deviations below were written before the first run of MSC Checker on these traces.

Usage: python3 evaluation/clients_eval.py [--reuse]     (needs Keycloak 26 from ../msc-drawer-conformance-keycloak and JAVA_HOME)
Writes evaluation/clients-results.md and evaluation/clients-report.json.
"""
import json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2')
JAVA = os.path.join(os.environ['JAVA_HOME'], 'bin', 'java')
MODEL = os.path.join(TOOL, 'config', 'reference-oidc-code-confidential.json')
REPS = 5
# IDP=dex: the same scenarios on the Dex of ../msc-drawer-conformance-dex (runs-dex/, clients-dex-*). The expectations
# for Dex are those below with one amendment learned on Keycloak and fixed before any run on Dex: mozilla-django-oidc
# answers a callback without state or code with a redirection, so no Error response is expected in those runs.
IDP = os.environ.get('IDP', 'keycloak')
RUNS = 'runs-dex' if IDP == 'dex' else 'runs'
OUT = 'clients-dex' if IDP == 'dex' else 'clients'
REJECT = ['missing:T4', 'missing:T5', 'unexpected:Error']
CLIENTS = [('authlib', 'authlib_client.py', ''), ('requests-oauthlib', 'requests_oauthlib_client.py', ''),
           ('mozilla-django-oidc', 'mozilla_django_oidc_client.py', 'BASIC_AUTH=1')]
SCENARIOS = []   # name, client file, Client environment, browser options, expected deviations
for cname, cfile, cenv in CLIENTS:
    SCENARIOS += [
        (f'{cname}-conforming', cfile, cenv, '', []),
        (f'{cname}-state-forged', cfile, cenv, '--tamper-state', ['constraint:C3'] + REJECT),
        (f'{cname}-state-removed', cfile, cenv, '--drop-param state', ['constraint:C3', 'field:T3.state']
         + [x for x in REJECT if not (IDP == 'dex' and cname == 'mozilla-django-oidc' and x == 'unexpected:Error')]),
        # a callback without code: T3 is defective; whether T4 follows depends on the library, so the expectation
        # on T4 is taken from the Client log (token request sent or not), not from MSC Checker
        (f'{cname}-code-removed', cfile, cenv, '--drop-param code', None),
    ]
SCENARIOS += [
    ('requests-oauthlib-nostate-state-forged', 'requests_oauthlib_client.py', 'OMIT_STATE=1', '--tamper-state',
     ['constraint:C3', 'constraint:C7']),
    ('requests-oauthlib-nostate-state-removed', 'requests_oauthlib_client.py', 'OMIT_STATE=1', '--drop-param state',
     ['constraint:C3', 'constraint:C7', 'field:T3.state']),
    # default configuration of mozilla-django-oidc: client credentials in the body of the token request
    ('mozilla-django-oidc-default-conforming', 'mozilla_django_oidc_client.py', '', '',
     ['field:T4.Authorization', 'malformed:T4']),
]


def oracle(clog):
    lines = clog.splitlines()
    tok = [l.split()[-1] for l in lines if l.startswith('token request')]
    return {'token_requests': tok, 'completed': 'callback completed' in lines,
            'rejected': any(l.startswith('callback rejected') for l in lines) and not tok,
            'marker': '; '.join(lines)}


def expected(exp, o, name=''):
    if exp is not None:
        return sorted(exp)
    base = ['constraint:C4', 'field:T3.code', 'malformed:T3', 'unexpected:Error']
    if IDP == 'dex' and name.startswith('mozilla-django-oidc'):
        base.remove('unexpected:Error')
    return sorted(base + (['missing:T5'] if o['token_requests'] else ['missing:T4', 'missing:T5']))


REUSE = '--reuse' in sys.argv
runs = []
for name, cfile, cenv, opts, exp in SCENARIOS:
    for k in range(1, REPS + 1):
        run = f'{name}-{k}'
        clog = os.path.join(ROOT, RUNS, run, 'client.log')
        if not (REUSE and os.path.exists(os.path.join(ROOT, RUNS, run, 'events.jsonl'))):
            out = subprocess.run([os.path.join(ROOT, 'run_client_scenario.sh'), run, cfile, cenv, opts],
                                 capture_output=True, text=True, cwd=ROOT, env=dict(os.environ, IDP=IDP)).stdout
            open(os.path.join(ROOT, RUNS, run, 'browser.log'), 'w').write(out.split('-- client log')[0])
        o = oracle(open(clog).read() if os.path.exists(clog) else '')
        runs.append(dict(scenario=name, run=run, oracle=o, expected=expected(exp, o, name)))

report = os.path.join(HERE, OUT + '-checker.json')
subprocess.run([JAVA, '-cp', os.path.join(TOOL, 'msc-logger-2.jar'), 'eu.fbk.msclogger.conformance.Checker', MODEL]
               + [os.path.join(RUNS, r['run'], 'events.jsonl') for r in runs] + ['--json', report],
               check=True, stdout=subprocess.DEVNULL, cwd=ROOT)
codes = {os.path.basename(os.path.dirname(r['run'])): sorted({v['code'] for v in r['violations']})
         for r in json.load(open(report))}
for r in runs:
    r['checker'] = codes[r['run']]
    r['agrees'] = r['checker'] == r['expected']
json.dump(runs, open(os.path.join(HERE, OUT + '-report.json'), 'w'), indent=1)

lines = ['# Live scenarios on ' + ('Dex 2.41.1' if IDP == 'dex' else 'Keycloak 26') + ' with Clients built on third-party OIDC libraries', '',
         f'{len(SCENARIOS)} scenarios, {REPS} runs each, {len(runs)} runs. Reference model and configuration of Phases 1 and 2: '
         'those of the Keycloak evaluation, unchanged. Outcome: read from the log of the Client, without MSC Checker.', '',
         '| Scenario | Runs | Outcome in the Client log | Deviations reported by MSC Checker | Runs equal to the expected deviations |',
         '|---|---|---|---|---|']
for name, *_ in SCENARIOS:
    rs = [r for r in runs if r['scenario'] == name]
    outs = sorted({r['oracle']['marker'] or 'no log line' for r in rs})
    devs = sorted({', '.join(r['checker']) or 'none' for r in rs})
    lines.append(f"| {name} | {len(rs)} | {' / '.join(outs)} | {' / '.join(devs)} | {sum(r['agrees'] for r in rs)}/{len(rs)} |")
FAULT = lambda r: 'state-forged' in r['scenario'] or 'state-removed' in r['scenario']
checks = {
    'C7 reported iff the Client log shows a successful token request after a forged or removed state':
        lambda r: ('constraint:C7' in r['checker']) == (FAULT(r) and '200' in r['oracle']['token_requests']),
    'T4 missing iff the Client log shows no token request':
        lambda r: ('missing:T4' in r['checker']) == (not r['oracle']['token_requests']),
    'Reported deviations equal to those expected': lambda r: r['agrees'],
}
lines += ['', '| Agreement check | Runs in agreement / runs |', '|---|---|']
for k, f in checks.items():
    lines.append(f'| {k} | {sum(bool(f(r)) for r in runs)}/{len(runs)} |')
open(os.path.join(HERE, OUT + '-results.md'), 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
