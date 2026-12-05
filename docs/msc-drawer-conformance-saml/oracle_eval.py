"""Live SAML 2.0 scenarios on Keycloak 26 with an outcome oracle that does not depend on MSC Checker.

For each run, the oracle records what actually happened, from the browser driver and the test SP:
  - completed: the SP accepted the Response and showed the application page ("Login completed (SAML)");
  - rejected:  the SP rejected the posted Response ("Invalid InResponseTo" or "Invalid SAMLResponse");
  - posted_to_test_acs: the browser was sent to post the Response to the test AssertionConsumerServiceURL;
  - idp_error: the IdP refused the AuthnRequest and showed an error page.
MSC Checker report of the same run is then compared with these outcomes.

Usage: python3 oracle_eval.py [--reuse]   (needs Keycloak 26 with make_saml_clients.py applied, and JAVA_HOME)
Writes oracle-results.md and oracle-report.json.
"""
import json, os, re, subprocess, sys

ROOT = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2')
JAVA = os.path.join(os.environ['JAVA_HOME'], 'bin', 'java')
MODEL = os.path.join(ROOT, 'reference-saml-sso.json')
REPS = 5
ATTACKER = 'ACS_URL=http://attacker.localhost:6060/acs'
SCENARIOS = [  # name, SP env, browser options
    ('conforming', '', ''),
    ('inresponseto-checked', '', '--tamper-inresponseto'),
    ('inresponseto-unchecked', 'CHECK_INRESPONSETO=0', '--tamper-inresponseto'),
    ('relaystate', '', '--tamper-relaystate'),
    ('acs-strict', ATTACKER, ''),
    ('acs-lax', 'SP_ENTITY_ID=msc-sp-lax ' + ATTACKER, ''),
    ('unsigned', 'SP_ENTITY_ID=msc-sp-unsigned', ''),
    ('drop-samlresponse', '', '--drop-param SAMLResponse'),
]


def oracle(log):
    out = re.search(r'^outcome: (.*)$', log, re.M)
    out = out.group(1) if out else ''
    return {'completed': 'Login completed (SAML)' in out,
            'rejected': bool(re.search(r'Invalid (InResponseTo|SAMLResponse)', out)),
            'posted_to_test_acs': 'post SAML form to attacker.localhost:6060/acs' in log,
            # the browser's requests only: the header line of the log repeats the SP settings, which name the test ACS
            'idp_error': out.startswith('no login form (') and not re.search(r'(-> |post SAML form to )attacker\.localhost', log),
            'outcome': out[:120]}


REUSE = '--reuse' in sys.argv
runs = []
for name, env, opts in SCENARIOS:
    for k in range(1, REPS + 1):
        run = f'{name}-{k}'
        blog = os.path.join(ROOT, 'runs', run, 'browser.log')
        if REUSE and os.path.exists(blog):
            log = open(blog).read()
        else:
            log = subprocess.run([os.path.join(ROOT, 'run_scenario.sh'), run, env, opts], capture_output=True,
                                 text=True, cwd=ROOT).stdout
            open(blog, 'w').write(log)
        runs.append(dict(scenario=name, run=run, oracle=oracle(log)))

report = os.path.join(ROOT, 'oracle-checker.json')
subprocess.run([JAVA, '-cp', os.path.join(TOOL, 'msc-logger-2.jar'), 'eu.fbk.msclogger.conformance.Checker', MODEL]
               + [os.path.join('runs', r['run'], 'events.jsonl') for r in runs] + ['--json', report],
               check=True, stdout=subprocess.DEVNULL, cwd=ROOT)
codes = {os.path.basename(os.path.dirname(r['run'])): sorted({v['code'] for v in r['violations']})
         for r in json.load(open(report))}
for r in runs:
    r['checker'] = codes[r['run']]
json.dump(runs, open(os.path.join(ROOT, 'oracle-report.json'), 'w'), indent=1)

# agreement between the reported findings and the observed outcomes; the faults come from the scenario definition
TAMPERED = ('inresponseto-checked', 'inresponseto-unchecked')
checks = {
    'C8 reported iff the SP completed the login with a Response whose InResponseTo was replaced (fault injected by the driver)':
        lambda r: ('constraint:C8' in r['checker']) == (r['oracle']['completed'] and r['scenario'] in TAMPERED),
    'SP rejected the posted Response iff T4 is missing after C3 or a defect of T3':
        lambda r: r['oracle']['rejected'] == ('missing:T4' in r['checker'] and ('constraint:C3' in r['checker'] or 'malformed:T3' in r['checker'])),
    'C1 with a SAMLResponse (T2 present) iff the Response was sent to the out-of-list test ACS':
        lambda r: ('constraint:C1' in r['checker'] and 'missing:T2' not in r['checker']) == r['oracle']['posted_to_test_acs'],
    'C1 with T2 missing iff the IdP refused the AuthnRequest with an error page':
        lambda r: ('constraint:C1' in r['checker'] and 'missing:T2' in r['checker']) == r['oracle']['idp_error'],
    'C7 reported iff the RelayState was replaced (fault injected by the driver)':
        lambda r: ('constraint:C7' in r['checker']) == (r['scenario'] == 'relaystate'),
    'Missing ResponseSignature reported iff the IdP client does not sign (configuration of the scenario)':
        lambda r: ('field:T2.ResponseSignature' in r['checker']) == (r['scenario'] == 'unsigned'),
}
lines = ['# Live SAML 2.0 scenarios on Keycloak 26 with an outcome classified without MSC Checker', '',
         f'{len(SCENARIOS)} scenarios, {REPS} runs each. Outcome: classified from the log of the browser driver, with the '
         'response markers of the test SP and of the IdP, without reading the findings of MSC Checker.', '',
         '| Scenario | Runs | Interpreted outcome | Recorded response marker | Deviations reported by MSC Checker |', '|---|---|---|---|---|']
for name, _, _ in SCENARIOS:
    rs = [r for r in runs if r['scenario'] == name]
    outs = sorted({r['oracle']['outcome'] for r in rs})
    devs = sorted({', '.join(r['checker']) or 'none' for r in rs})
    interp = sorted({', '.join(k for k in ('completed', 'rejected', 'idp_error', 'posted_to_test_acs') if r['oracle'][k]) or 'none' for r in rs})
    lines.append(f"| {name} | {len(rs)} | {' / '.join(interp)} | {' / '.join(outs)} | {' / '.join(devs)} |")
lines += ['', '| Agreement check (iff, whole suite) | Runs in agreement / runs |', '|---|---|']
for k, f in checks.items():
    lines.append(f'| {k} | {sum(bool(f(r)) for r in runs)}/{len(runs)} |')
open(os.path.join(ROOT, 'oracle-results.md'), 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
