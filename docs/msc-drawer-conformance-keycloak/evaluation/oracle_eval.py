"""Live scenarios on Keycloak 26 with an outcome oracle that does not depend on the checker.

For each run, the oracle records what actually happened, from the browser driver and the test Client:
  - token:     the Client received a token response containing an access token (its page says "Login completed");
               this does not establish ID Token validation or an application session;
  - rejected:  the Client rejected the callback ("Invalid state");
  - redirected_to_test_uri: the AS redirected the browser to the attacker's redirection URI (destination only: the driver
               does not record the query, so whether the redirection carried a code is not part of the oracle);
  - as_error:  the AS refused the authorization request and showed an error page.
The checker report of the same run is then compared with these outcomes.

Usage: python3 evaluation/oracle_eval.py [--reuse] [--tls] [--oauth]
  --oauth: plain OAuth 2.0 (RFC 6749) runs: the test Client sends no openid scope and no nonce, and the runs are
           checked against evaluation/reference-oauth-code-confidential.json   (needs Keycloak 26 from docker-compose.yml and JAVA_HOME)
Writes evaluation/oracle-results.md and evaluation/oracle-report.json.
"""
import json, os, re, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2')
JAVA = os.path.join(os.environ['JAVA_HOME'], 'bin', 'java')
import sys
TLS = '--tls' in sys.argv   # HTTPS runs: run_scenario_tls.sh, Keycloak on https://localhost:8443, model with the https URI
MODEL = (os.path.join(HERE, 'reference-oidc-code-confidential-tls.json') if TLS
         else os.path.join(TOOL, 'config', 'reference-oidc-code-confidential.json'))
SCRIPT = 'run_scenario_tls.sh' if TLS else 'run_scenario.sh'
PREFIX, SUFFIX = ('oracle-tls-', '-tls') if TLS else ('oracle-', '')
OAUTH = '--oauth' in sys.argv
if OAUTH:
    MODEL = os.path.join(HERE, 'reference-oauth-code-confidential.json')
    PREFIX, SUFFIX = PREFIX.replace('oracle-', 'oracle-oauth-'), SUFFIX + '-oauth'
REPS = 5
ATTACKER = 'REDIRECT_URI=' + ('https' if TLS else 'http') + '://attacker.localhost:6060/cb'
SCENARIOS = [  # name, Client env, browser options
    ('conforming', '', ''),
    ('state-checked', '', '--tamper-state'),
    ('csrf', 'CHECK_STATE=0', '--tamper-state'),
    ('redirect-strict', ATTACKER, ''),
    ('redirect-lax', 'CLIENT_ID=msc-rp-lax ' + ATTACKER, ''),
    ('client-secret-post', 'CLIENT_AUTH=post', ''),
    # faults injected in the HTTP messages, before capture (not in the recorded events)
    ('http-drop-code', '', '--drop-param code'),
    ('http-drop-state', '', '--drop-param state'),
    ('http-drop-state-unchecked', 'CHECK_STATE=0', '--drop-param state'),
]


def oracle(log):
    out = re.search(r'^outcome: (.*)$', log, re.M)
    out = out.group(1) if out else ''
    return {'token': 'Login completed' in out,
            'rejected': 'Invalid state' in out,
            'redirected_to_test_uri': bool(re.search(r'-> attacker\.localhost:6060/cb', log)),
            'as_error': out.startswith('no login form (') and not re.search(r'-> attacker\.localhost', log),
            'token_failed': 'Token request failed' in out,
            'outcome': out[:120]}


REUSE = '--reuse' in sys.argv   # recompute the comparison from the browser logs of the recorded runs
runs = []
for name, env, opts in SCENARIOS:
    for k in range(1, REPS + 1):
        run = f'{PREFIX}{name}-{k}'
        blog = os.path.join(ROOT, 'runs', run, 'browser.log')
        if REUSE and os.path.exists(blog):
            log = open(blog).read()
        else:
            log = subprocess.run([os.path.join(ROOT, SCRIPT), run, ('PROTOCOL=oauth ' + env).strip() if OAUTH else env, opts], capture_output=True,
                                 text=True, cwd=ROOT).stdout
            open(blog, 'w').write(log)
        runs.append(dict(scenario=name, run=run, oracle=oracle(log)))

report = os.path.join(HERE, f'oracle-checker{SUFFIX}.json')
subprocess.run([JAVA, '-cp', os.path.join(TOOL, 'msc-logger-2.jar'), 'eu.fbk.msclogger.conformance.Checker', MODEL]
               + [os.path.join('runs', r['run'], 'events.jsonl') for r in runs] + ['--json', report],
               check=True, stdout=subprocess.DEVNULL, cwd=ROOT)   # run paths relative to ROOT
codes = {os.path.basename(os.path.dirname(r['run'])): sorted({v['code'] for v in r['violations']})
         for r in json.load(open(report))}
for r in runs:
    r['checker'] = codes[r['run']]
json.dump(runs, open(os.path.join(HERE, f'oracle-report{SUFFIX}.json'), 'w'), indent=1)

# agreement between reported constraints and the observed outcomes; the faults come from the scenario definition,
# not from the report
FORGED = ('state-checked', 'csrf')
DROPPED_STATE = ('http-drop-state', 'http-drop-state-unchecked')
checks = {
    'C7 reported iff the Client obtained an access token after a forged or removed state (faults injected by the driver)':
        lambda r: ('constraint:C7' in r['checker']) == (r['oracle']['token'] and r['scenario'] in FORGED + DROPPED_STATE),
    'Client rejected the callback iff T4 is missing after C3 or a missing state':
        lambda r: r['oracle']['rejected'] == ('missing:T4' in r['checker'] and ('constraint:C3' in r['checker'] or 'field:T3.state' in r['checker'])),
    'C1 with an AuthResponse (T2 present) iff the authorization response named the out-of-list test URI':
        lambda r: ('constraint:C1' in r['checker'] and 'missing:T2' not in r['checker']) == r['oracle']['redirected_to_test_uri'],
    'C1 with T2 missing iff the AS refused the request with an error page':
        lambda r: ('constraint:C1' in r['checker'] and 'missing:T2' in r['checker']) == r['oracle']['as_error'],
    'C7 reported whenever the Client obtained an access token with a forged or removed state (faults injected by the driver)':
        lambda r: not (r['oracle']['token'] and r['scenario'] in FORGED + DROPPED_STATE) or 'constraint:C7' in r['checker'],
    'Callback without code reported as a defect of T3 rather than as a missing T3':
        lambda r: r['scenario'] != 'http-drop-code' or ('field:T3.code' in r['checker'] and 'missing:T3' not in r['checker']),
}
lines = ['# Live scenarios on Keycloak 26' + (' over HTTPS' if TLS else '') + (', plain OAuth 2.0' if OAUTH else '') + ' with an outcome classified without the checker', '',
         f'{len(SCENARIOS)} scenarios, {REPS} runs each. Outcome: classified from the log of the browser driver, with the response markers of the test Client and of the AS, '
         'without reading the findings of the checker.', '',
         '| Scenario | Runs | Interpreted outcome | Recorded response marker | Deviations reported by the checker |', '|---|---|---|---|---|']
for name, _, _ in SCENARIOS:
    rs = [r for r in runs if r['scenario'] == name]
    outs = sorted({r['oracle']['outcome'] for r in rs})
    devs = sorted({', '.join(r['checker']) or 'none' for r in rs})
    interp = sorted({', '.join(k for k in ('token', 'rejected', 'token_failed', 'as_error', 'redirected_to_test_uri') if r['oracle'][k]) or 'none' for r in rs})
    lines.append(f"| {name} | {len(rs)} | {' / '.join(interp)} | {' / '.join(outs)} | {' / '.join(devs)} |")
# runs to which each check applies: the iff checks apply to all runs; the two one-way checks only to the runs
# that satisfy their premise
applies = {k: (lambda r: True) for k in checks}
keys = list(checks)
applies[keys[4]] = lambda r: r['oracle']['token'] and r['scenario'] in FORGED + DROPPED_STATE
applies[keys[5]] = lambda r: r['scenario'] == 'http-drop-code'
lines += ['', '| Agreement check | Runs in agreement / runs considered (iff checks: whole suite, including runs where both sides are false; one-way checks: runs that satisfy the premise) |', '|---|---|']
for k, f in checks.items():
    app = [r for r in runs if applies[k](r)]
    lines.append(f'| {k} | {sum(bool(f(r)) for r in app)}/{len(app)} |')
open(os.path.join(HERE, f'oracle-results{SUFFIX}.md'), 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
