"""Known vulnerability in unmodified third-party software: Authlib 1.6.5 (CVE-2025-68158, GHSA-fg6f-75jq-6523)
and 1.6.6 (fixed). The same Client (clients/authlib_client.py) runs on both versions as a confidential OIDC
Client of the local Keycloak, through the MSC Logger proxy. MSC Checker, the reference model and the
configuration of Phases 1 and 2 are those of ../msc-drawer-conformance-clients, unchanged. The outcome of
each run is read from the event log of Keycloak. See README-authlib.md.

The distinguishing scenario is 'state-foreign-valid': the callback carries a state that the Client itself
issued in a *different* browser session (captured from a second /login, which leaves it in the cache-backed
store), with the victim's own code kept. Before 1.6.6 the callback accepts it (the store is not bound to the
session) and exchanges the code; 1.6.6 rejects it before the exchange.

Usage: python3 evaluation/authlib_eval.py [--smoke] [--reuse]
"""
import json, os, subprocess, sys, time, urllib.request, urllib.error, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, '..', 'msc-drawer-conformance-apps'))
import setup_realm  # noqa: E402

KC = os.path.join(ROOT, '..', 'msc-drawer-conformance-keycloak')
APPS = os.path.join(ROOT, '..', 'msc-drawer-conformance-apps')
DRIVER_PY = os.path.join(ROOT, '..', 'msc-drawer-conformance-clients', '.venv', 'bin', 'python')
TOOL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2')
JH = os.environ.get('JAVA_HOME') or subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip()
JAVA = os.path.join(JH, 'bin', 'java')
JAR = os.path.join(TOOL, 'msc-logger-2.jar')
MODEL = os.path.join(TOOL, 'config', 'reference-oidc-code-confidential.json')
ISSUER = 'http://localhost:8080/realms/msc-study'
OIDC = ISSUER + '/protocol/openid-connect'
DISCOVERY = ISSUER + '/.well-known/openid-configuration'
VERSIONS = {'authlib-1.6.5': '.venv-authlib-165', 'authlib-1.6.6': '.venv-authlib-166'}
SCENARIOS = {'conforming': [], 'state-foreign-valid': ['FOREIGN'], 'state-forged': ['--tamper-state'],
             'state-removed': ['--drop-param', 'state']}
TAMPER = ('state-foreign-valid', 'state-forged', 'state-removed')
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


def foreign_state():
    """GET /login once directly (a second, separate session). authorize_redirect leaves the state in the
    cache-backed store and returns a 302 to the IdP whose query carries it. We do not follow the redirect,
    so no code is issued for it; we only reuse the state value."""
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a):
            return None
    op = urllib.request.build_opener(NoRedirect)
    loc = None
    try:
        op.open('http://127.0.0.1:5050/login', timeout=10)
    except urllib.error.HTTPError as e:
        loc = e.headers.get('Location')
    if not loc:
        return None
    return dict(urllib.parse.parse_qsl(urllib.parse.urlparse(loc).query)).get('state')


def run(venv, name, scenario, opts):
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
               NO_PROXY='', no_proxy='', OIDC_DISCOVERY=DISCOVERY, CLIENT_ID='msc-rp',
               CLIENT_SECRET=setup_realm.ENV['RP_CLIENT_SECRET'])
    py = os.path.join(ROOT, venv, 'bin', 'python')
    client = subprocess.Popen([py, '-c', 'import authlib_client; authlib_client.app.run(host="127.0.0.1", '
                               'port=5050, threaded=True)'], cwd=os.path.join(ROOT, 'clients'), env=env,
                              stdout=open(os.path.join(d, 'client.out'), 'w'), stderr=subprocess.STDOUT)
    time.sleep(2)
    ok = wait(5050)
    drv_opts = list(opts)
    if drv_opts and drv_opts[0] == 'FOREIGN':
        st = foreign_state()
        drv_opts = ['--set-state', st] if st else []
        open(os.path.join(d, 'foreign-state.txt'), 'w').write(st or 'NONE')
    setup_realm.events('msc-rp')
    out = subprocess.run([DRIVER_PY, os.path.join(APPS, 'app_flow.py'), '--proxy', 'http://127.0.0.1:8081',
                          '--start', 'http://localhost:5050/login', '--callback-path', '/cb', *drv_opts],
                         capture_output=True, text=True)
    open(os.path.join(d, 'browser.log'), 'w').write(('' if ok else 'CLIENT NOT READY\n') + out.stdout + out.stderr[-1500:])
    time.sleep(1)
    json.dump(setup_realm.events('msc-rp'), open(os.path.join(d, 'idp-events.json'), 'w'))
    client.terminate()
    proxy.terminate()
    for p in (8081, 8082, 5050):
        kill_port(p)


if '--smoke' in sys.argv:
    for version, venv in VERSIONS.items():
        for scen in ('conforming', 'state-foreign-valid'):
            name = 'smoke-' + version + '-' + scen
            run(venv, name, scen, SCENARIOS[scen])
            d = os.path.join(ROOT, 'runs', name)
            print('==', version, scen)
            print(open(os.path.join(d, 'browser.log')).read().rstrip())
            print('-- IdP event log:', json.load(open(os.path.join(d, 'idp-events.json'))))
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
                run(venv, name, scen, opts)
            blog = open(os.path.join(d, 'browser.log')).read()
            oc = [ln for ln in blog.splitlines() if ln.startswith('outcome:')]
            runs.append(dict(version=version, scenario=scen, run=name, outcome=oc[-1] if oc else 'no outcome',
                             idp_events=json.load(open(os.path.join(d, 'idp-events.json')))))

out = os.path.join(HERE, 'authlib-checker.json')
subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', MODEL]
               + [os.path.join('runs', r['run'], 'events.jsonl') for r in runs] + ['--json', out],
               check=True, stdout=subprocess.DEVNULL, cwd=ROOT)
codes = {os.path.basename(os.path.dirname(x['run'])): sorted({v['code'] for v in x['violations']}) for x in json.load(open(out))}
for r in runs:
    r['checker'] = codes[r['run']]
    r['token_request'] = bool(r['idp_events'])
    vuln = r['version'].endswith('1.6.5')
    expect_token = (r['scenario'] == 'conforming') or (r['scenario'] == 'state-foreign-valid' and vuln)
    r['P1'] = r['token_request'] == expect_token
    r['P2'] = ('constraint:C7' in r['checker']) == (r['scenario'] == 'state-foreign-valid' and vuln)
    r['P3'] = ('constraint:C7' in r['checker']) == (r['scenario'] in TAMPER and r['token_request'])
json.dump(runs, open(os.path.join(HERE, 'authlib-report.json'), 'w'), indent=1)

lines = ['# Authlib 1.6.5 (CVE-2025-68158) and 1.6.6 (fixed) as Clients on Keycloak 26.4.0', '',
         f'{len(runs)} runs: 2 versions x {len(SCENARIOS)} scenarios x {REPS}. Outcome: event log of Keycloak.',
         'Cache-backed state storage (the configuration the advisory concerns).', '',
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
          f"| P1: a token request follows the foreign valid state exactly with 1.6.5 (IdP log) | {sum(r['P1'] for r in runs)}/{len(runs)} |",
          f"| P2: C7 reported exactly in the runs of 1.6.5 with the foreign valid state | {sum(r['P2'] for r in runs)}/{len(runs)} |",
          f"| P3: C7 reported iff the IdP log shows a code-to-token event after a tampered state | {sum(r['P3'] for r in runs)}/{len(runs)} |"]
open(os.path.join(HERE, 'authlib-results.md'), 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
