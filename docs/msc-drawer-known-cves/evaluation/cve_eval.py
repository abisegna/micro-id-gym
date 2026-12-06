"""Known vulnerability in unmodified third-party software: fastapi-sso 0.18.0 (CVE-2025-14546) and 0.19.0 (fixed).
MSC Checker, the reference model and the configuration of Phases 1 and 2 are those of ../msc-drawer-conformance-clients,
unchanged. The outcome of each run is read from the event log of Keycloak. See README.md.

Usage: python3 evaluation/cve_eval.py [--smoke] [--reuse]
"""
import json, os, subprocess, sys, time, urllib.request, urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, '..', 'msc-drawer-conformance-apps'))
import setup_realm  # noqa: E402

KC = os.path.join(ROOT, '..', 'msc-drawer-conformance-keycloak')
TOOL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2')
JH = os.environ.get('JAVA_HOME') or subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip()
JAVA = os.path.join(JH, 'bin', 'java')
JAR = os.path.join(TOOL, 'msc-logger-2.jar')
MODEL = os.path.join(TOOL, 'config', 'reference-oidc-code-confidential.json')
OIDC = 'http://localhost:8080/realms/msc-study/protocol/openid-connect'
VERSIONS = {'fastapi-sso-0.18.0': '.venv-fastapisso-018', 'fastapi-sso-0.19.0': '.venv-fastapisso-019'}
SCENARIOS = {'conforming': [], 'state-forged': ['--tamper-state'], 'state-removed': ['--drop-param', 'state']}
REPS = 5


def kill_port(port):
    out = subprocess.run(['lsof', '-ti', f'tcp:{port}', '-sTCP:LISTEN'], capture_output=True, text=True).stdout
    for p in out.split():
        subprocess.run(['kill', p])


def wait(port, tries=40):
    for _ in range(tries):
        try:
            urllib.request.urlopen(f'http://127.0.0.1:{port}/', timeout=2)
            return True
        except urllib.error.HTTPError:
            return True
        except Exception:
            time.sleep(0.5)
    return False


def run(venv, name, opts):
    d = os.path.join(ROOT, 'runs', name)
    os.makedirs(d, exist_ok=True)
    for f in ('events.jsonl', 'idp-events.json'):
        if os.path.exists(os.path.join(d, f)):
            os.remove(os.path.join(d, f))
    cfg = json.load(open(os.path.join(ROOT, 'config', 'oidc-keycloak.json')))
    cfg['webapp'] = ''
    cfg['eventLog'] = f'runs/{name}/events.jsonl'
    json.dump(cfg, open(os.path.join(d, 'config.json'), 'w'), indent=1)
    for p in (8081, 8082, 5050):
        kill_port(p)
    time.sleep(1)
    main_class = 'eu.fbk.msclogger.' + 'Standalone' + 'Proxy'
    proxy = subprocess.Popen([JAVA, '-cp', JAR, main_class, f'runs/{name}/config.json'], cwd=ROOT,
                             stdout=open(os.path.join(d, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)
    env = dict(os.environ, HTTP_PROXY='http://127.0.0.1:8082', http_proxy='http://127.0.0.1:8082',
               NO_PROXY='', no_proxy='', AUTH_URL=OIDC + '/auth', TOKEN_URL=OIDC + '/token',
               USERINFO_URL=OIDC + '/userinfo', CLIENT_ID='msc-rp',
               CLIENT_SECRET=setup_realm.ENV['RP_CLIENT_SECRET'])
    py = os.path.join(ROOT, venv, 'bin', 'python')
    client = subprocess.Popen([py, '-m', 'uvicorn', 'fastapi_sso_client:app', '--host', '127.0.0.1', '--port', '5050',
                               '--log-level', 'warning'], cwd=os.path.join(ROOT, 'clients'), env=env,
                              stdout=open(os.path.join(d, 'client.out'), 'w'), stderr=subprocess.STDOUT)
    time.sleep(2)
    ok = wait(5050)
    setup_realm.events('msc-rp')
    drv = os.path.join(KC, 'verify_flow.py')
    out = subprocess.run(['python3', '-I', drv, '--proxy', 'http://127.0.0.1:8081', *opts], capture_output=True, text=True)
    open(os.path.join(d, 'browser.log'), 'w').write(('' if ok else 'CLIENT NOT READY\n') + out.stdout + out.stderr[-1500:])
    time.sleep(1)
    json.dump(setup_realm.events('msc-rp'), open(os.path.join(d, 'idp-events.json'), 'w'))
    client.terminate()
    proxy.terminate()
    for p in (8081, 8082, 5050):
        kill_port(p)


if '--smoke' in sys.argv:
    for version, venv in VERSIONS.items():
        name = 'smoke-' + version
        run(venv, name, [])
        d = os.path.join(ROOT, 'runs', name)
        print('==', version)
        print(open(os.path.join(d, 'browser.log')).read().rstrip())
        print('-- IdP event log:', json.load(open(os.path.join(d, 'idp-events.json'))))
        print('-- client output:', open(os.path.join(d, 'client.out')).read()[-600:].strip() or '(empty)')
        ev = os.path.join(d, 'events.jsonl')
        print('-- captured events:', sum(1 for _ in open(ev)) if os.path.exists(ev) else 'none')
    raise SystemExit(0)

REUSE = '--reuse' in sys.argv
runs = []
for version, venv in VERSIONS.items():
    for scen, opts in SCENARIOS.items():
        for k in range(1, REPS + 1):
            name = f'{version}-{scen}-{k}'
            d = os.path.join(ROOT, 'runs', name)
            if not (REUSE and os.path.exists(os.path.join(d, 'idp-events.json'))):
                run(venv, name, opts)
            blog = open(os.path.join(d, 'browser.log')).read()
            oc = [ln for ln in blog.splitlines() if ln.startswith('outcome:')]
            runs.append(dict(version=version, scenario=scen, run=name, outcome=oc[-1] if oc else 'no outcome',
                             idp_events=json.load(open(os.path.join(d, 'idp-events.json')))))

out = os.path.join(HERE, 'cve-checker.json')
subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', MODEL]
               + [os.path.join('runs', r['run'], 'events.jsonl') for r in runs] + ['--json', out],
               check=True, stdout=subprocess.DEVNULL, cwd=ROOT)
codes = {os.path.basename(os.path.dirname(x['run'])): sorted({v['code'] for v in x['violations']}) for x in json.load(open(out))}
FAULT = ('state-forged', 'state-removed')
for r in runs:
    r['checker'] = codes[r['run']]
    r['token_request'] = bool(r['idp_events'])
    vuln = r['version'].endswith('0.18.0')
    r['P1'] = (r['scenario'] in FAULT and vuln) == r['token_request'] if r['scenario'] in FAULT else r['token_request']
    r['P2'] = ('constraint:C7' in r['checker']) == (r['scenario'] in FAULT and vuln)
    r['P3'] = ('constraint:C7' in r['checker']) == (r['scenario'] in FAULT and r['token_request'])
json.dump(runs, open(os.path.join(HERE, 'cve-report.json'), 'w'), indent=1)

lines = ['# fastapi-sso 0.18.0 (CVE-2025-14546) and 0.19.0 (fixed) as Clients on Keycloak 26.4.0', '',
         f'{len(runs)} runs: 2 versions x {len(SCENARIOS)} scenarios x {REPS}. Outcome: event log of Keycloak.', '',
         '| Version | Scenario | Code-to-token events (IdP log) | Outcome seen by the browser | Deviations reported by MSC Checker |',
         '|---|---|---|---|---|']
for version in VERSIONS:
    for scen in SCENARIOS:
        rs = [r for r in runs if r['version'] == version and r['scenario'] == scen]
        def col(f):
            return ' / '.join(sorted({f(r) for r in rs}))
        lines.append(f"| {version} | {scen} | {col(lambda r: ', '.join(r['idp_events']) or 'none')} | "
                     f"{col(lambda r: r['outcome'][9:70])} | {col(lambda r: ', '.join(r['checker']) or 'none')} |")
lines += ['', '| Prediction fixed before the runs | Runs in agreement / runs |', '|---|---|',
          f"| P1: a token request follows a forged or removed state exactly with 0.18.0 (IdP log) | {sum(r['P1'] for r in runs)}/{len(runs)} |",
          f"| P2: C7 reported exactly in the runs of 0.18.0 with a forged or removed state | {sum(r['P2'] for r in runs)}/{len(runs)} |",
          f"| P3: C7 reported iff the IdP log shows a code-to-token event after a forged or removed state | {sum(r['P3'] for r in runs)}/{len(runs)} |"]
open(os.path.join(HERE, 'cve-results.md'), 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
