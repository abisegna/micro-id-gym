"""Live SAML 2.0 scenarios on the unmodified authentik SAML Source (CVE-2026-94612), with the patched release as a
control, and an outcome oracle that does not depend on MSC Checker.

The Service Provider is authentik (the vulnerable 2026.8.1 on :9100, the patched 2026.8.2 on :9101); the honest IdP
is the Keycloak 26 of ../msc-drawer-conformance-keycloak. For each run the oracle records, from the browser driver,
whether the browser reached the application as the victim (T4, user=tester). MSC Checker's report of the same run,
produced with the frozen model, is then compared with that outcome.

Usage: python3 oracle_eval.py [--reuse]   (needs both authentik stacks up, Keycloak with make_authentik_clients.py
applied to each, and JAVA_HOME). Writes oracle-results.md and oracle-report.json.
"""
import json, os, re, subprocess, sys

ROOT = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2')
JAVA = os.path.join(os.environ.get('JAVA_HOME', ''), 'bin', 'java')
MODEL = os.path.join(ROOT, 'reference-saml-authentik.json')
REPS = 5
RELEASE = {'9100': '2026.8.1 (vulnerable)', '9101': '2026.8.2 (fixed)'}
SCENARIOS = [  # name, authentik port, driver options
    ('conforming',            '9100', '--mode conforming'),
    ('conforming',            '9101', '--mode conforming'),
    ('confusion-foreign-sp',  '9100', '--mode confusion --foreign other'),
    ('confusion-foreign-sp',  '9101', '--mode confusion --foreign other'),
    ('confusion-unsolicited', '9100', '--mode confusion --foreign authentik'),
    ('confusion-unsolicited', '9101', '--mode confusion --foreign authentik'),
]


def oracle(log):
    out = re.search(r'^outcome: (.*)$', log, re.M)
    out = out.group(1) if out else ''
    return {'completed': out.strip() == 'signed in', 'outcome': out[:80]}


REUSE = '--reuse' in sys.argv
runs = []
for name, port, opts in SCENARIOS:
    for k in range(1, REPS + 1):
        run = f'{name}-{port}-{k}'
        blog = os.path.join(ROOT, 'runs', run, 'browser.log')
        if REUSE and os.path.exists(blog):
            log = open(blog).read()
        else:
            log = subprocess.run([os.path.join(ROOT, 'run_scenario.sh'), run, f'http://localhost:{port}', opts],
                                 capture_output=True, text=True, cwd=ROOT).stdout
            os.makedirs(os.path.dirname(blog), exist_ok=True)
            open(blog, 'w').write(log)
        runs.append(dict(scenario=name, port=port, run=run, oracle=oracle(log)))

report = os.path.join(ROOT, 'oracle-checker.json')
subprocess.run([JAVA, '-cp', os.path.join(TOOL, 'msc-logger-2.jar'), 'eu.fbk.msclogger.conformance.Checker', MODEL]
               + [os.path.join('runs', r['run'], 'events.jsonl') for r in runs] + ['--json', report],
               check=True, stdout=subprocess.DEVNULL, cwd=ROOT)
codes = {r['run']: sorted(v['code'] for v in r['violations']) for r in json.load(open(report))}
for r in runs:
    r['checker'] = codes[os.path.join('runs', r['run'], 'events.jsonl')]

# agreement between the reported findings and the observed outcomes (the faults come from the scenario definition)
CONFUSION = ('confusion-foreign-sp', 'confusion-unsolicited')
checks = {
    'P1: the browser reached the application (T4) iff conforming, or an injected assertion whose binding the SP did not check completed the login':
        lambda r: r['oracle']['completed'] == (r['scenario'] == 'conforming'
                   or r['scenario'] == 'confusion-unsolicited'
                   or (r['scenario'] == 'confusion-foreign-sp' and r['port'] == '9100')),
    'P2: MSC Checker reports C3 (InResponseTo) iff the run delivered an assertion not answering the AuthnRequest (any confusion run, either release)':
        lambda r: ('constraint:C3' in r['checker']) == (r['scenario'] in CONFUSION),
    'P3: MSC Checker reports C8 (access despite C3) iff the SP completed such a login; T4 is missing iff it rejected it':
        lambda r: ('constraint:C8' in r['checker']) == (r['scenario'] in CONFUSION and r['oracle']['completed'])
                   and ('missing:T4' in r['checker']) == (r['scenario'] in CONFUSION and not r['oracle']['completed']),
    'P4: conforming runs conform (no deviation) on both releases':
        lambda r: (r['scenario'] != 'conforming') or (r['checker'] == []),
}

json.dump(runs, open(os.path.join(ROOT, 'oracle-report.json'), 'w'), indent=1)
lines = ['# Live SAML scenarios on authentik (CVE-2026-94612), outcome classified without MSC Checker', '',
         f'{len(SCENARIOS)} scenarios, {REPS} runs each ({len(runs)} runs). SP: authentik 2026.8.1 (vulnerable, :9100) '
         'and 2026.8.2 (fixed, :9101); IdP: Keycloak 26. Outcome: whether the browser reached the application as the '
         'victim (T4), from the driver log, without reading MSC Checker.', '',
         '| Scenario | Release | Runs | Reached app (T4) | Deviations reported by MSC Checker |', '|---|---|---|---|---|']
for name, port, _ in SCENARIOS:
    rs = [r for r in runs if r['scenario'] == name and r['port'] == port]
    app = sum(r['oracle']['completed'] for r in rs)
    devs = sorted({', '.join(r['checker']) or 'none' for r in rs})
    lines.append(f"| {name} | {RELEASE[port]} | {len(rs)} | {app}/{len(rs)} | {' / '.join(devs)} |")
lines += ['', '| Agreement check (iff, whole suite) | Runs in agreement / runs |', '|---|---|']
for k, f in checks.items():
    lines.append(f'| {k} | {sum(bool(f(r)) for r in runs)}/{len(runs)} |')
open(os.path.join(ROOT, 'oracle-results.md'), 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
