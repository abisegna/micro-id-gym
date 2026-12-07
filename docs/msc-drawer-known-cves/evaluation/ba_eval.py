"""Known vulnerability in unmodified third-party software: better-auth 1.6.1 (GHSA-wxw3-q3m9-c3jr) and 1.6.2 (fixed).
Both releases run from their own image (clients/app.mjs, unchanged) as the OIDC Client, through the MSC Logger proxy,
against the local Keycloak 26. MSC Checker, the reference model and the configuration of Phases 1 and 2 are those of
../msc-drawer-conformance-clients, unchanged except for the endpoints and the registered redirection URI of this Client.
The outcome of each run is read from the event log of Keycloak. See README.md.

Usage: python3 evaluation/ba_eval.py [--register] [--smoke] [--reuse] [--cookie]

--cookie: second configuration, with the OAuth state kept in a cookie (better-auth/app-cookie, images msc-ba-cookie);
run names start with 'cookie-' and the outputs are ba-cookie-checker.json, ba-cookie-report.json, ba-cookie-results.md.
--fixed: third configuration, the state in a cookie as in --cookie, with the application fault of the first two
configurations corrected (better-auth/app-fixed: the memory database is created with its tables, so a login can
complete; '/' reports whether a session exists); images msc-ba-fixed, run names 'fixed-', outputs ba-fixed-*.
"""
import json, os, socket, subprocess, sys, time, urllib.request, urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, '..', 'msc-drawer-conformance-apps'))
import setup_realm  # noqa: E402

KC = os.path.join(ROOT, '..', 'msc-drawer-conformance-keycloak')
TOOL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2')
JH = os.environ.get('JAVA_HOME') or subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip()
JAVA = os.path.join(JH, 'bin', 'java')
JAR = os.environ.get('MSC_JAR') or os.path.join(TOOL, 'msc-logger-2.jar')  # MSC_JAR: the jar frozen at fcaa97d
MODEL = os.path.join(TOOL, 'config', 'reference-oidc-code-confidential.json')
APPS = os.path.join(ROOT, '..', 'msc-drawer-conformance-apps')
DRIVER_PY = os.path.join(ROOT, '..', 'msc-drawer-conformance-clients', '.venv', 'bin', 'python')
ISSUER = 'http://localhost:8080/realms/msc-study'
OIDC = ISSUER + '/protocol/openid-connect'
SECRET = setup_realm.ENV['RP_CLIENT_SECRET']
CLIENT_ID = 'msc-ba'
CB = '/api/auth/oauth2/callback/kc'
REDIRECT = 'http://localhost:5050' + CB
COOKIE = '--cookie' in sys.argv
FIXED = '--fixed' in sys.argv
PFX, IMG, OUT = ('fixed-', 'msc-ba-fixed', 'ba-fixed') if FIXED else ('cookie-', 'msc-ba-cookie', 'ba-cookie') if COOKIE else ('', 'msc-ba', 'ba')
VERSIONS = {PFX + 'better-auth-1.6.1': IMG + ':1.6.1', PFX + 'better-auth-1.6.2': IMG + ':1.6.2'}
SCENARIOS = {'conforming': [], 'state-forged': ['--tamper-state'], 'state-removed': ['--drop-param', 'state']}
REPS = 5
HEX = os.urandom(16).hex()


def sh(*cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def stop_app():
    sh('docker', 'rm', '-f', 'msc-app', 'msc-net')


def wait_tcp(port, tries=60):
    for _ in range(tries):
        try:
            socket.create_connection(('127.0.0.1', port), timeout=2).close()
            return True
        except Exception:
            time.sleep(1)
    return False


def wait_http(port, path='/', tries=60):
    for _ in range(tries):
        try:
            urllib.request.urlopen(f'http://127.0.0.1:{port}{path}', timeout=2)
            return True
        except urllib.error.HTTPError:
            return True
        except Exception:
            time.sleep(1)
    return False


def start_app(image, log):
    stop_app()
    sh('docker', 'run', '-d', '--name', 'msc-net', '-p', '127.0.0.1:5050:5050', 'alpine/socat:1.8.0.3',
       'TCP-LISTEN:8080,fork,reuseaddr,bind=127.0.0.1', 'TCP:host.docker.internal:8082')
    env = {'OIDC': OIDC, 'CLIENT_ID': CLIENT_ID, 'CLIENT_SECRET': SECRET, 'SECRET': HEX + HEX}
    envfile = os.path.join(ROOT, '.env.ba')
    open(envfile, 'w').writelines(f'{k}={v}\n' for k, v in env.items())
    sh('docker', 'run', '-d', '--name', 'msc-app', '--network', 'container:msc-net', '--env-file', envfile, image)
    ok = wait_tcp(5050) and wait_http(5050, '/login')
    os.remove(envfile)
    log.write('application ' + ('ready' if ok else 'NOT READY') + '\n')
    return ok


def build_config(name):
    cfg = json.load(open(os.path.join(ROOT, 'config', 'oidc-keycloak.json')))
    cfg['webapp'] = ''
    cfg['eventLog'] = f'runs/{name}/events.jsonl'
    for e in cfg['endpoints']:
        if e['actor'] == 'Client':
            e['path'] = '/login' if e['path'] == '/login' else CB
    for l in cfg['labels']:
        if l.get('path') == '/cb':
            l['path'] = CB
    return cfg


def run(image, name, opts, fresh):
    d = os.path.join(ROOT, 'runs', name)
    os.makedirs(d, exist_ok=True)
    for f in ('events.jsonl', 'idp-events.json'):
        if os.path.exists(os.path.join(d, f)):
            os.remove(os.path.join(d, f))
    json.dump(build_config(name), open(os.path.join(d, 'config.json'), 'w'), indent=1)
    model = open(MODEL).read().replace('http://localhost:5050/cb', REDIRECT)
    os.makedirs(os.path.join(ROOT, 'runs', '_model'), exist_ok=True)
    open(os.path.join(ROOT, 'runs', '_model', 'model.json'), 'w').write(model)
    sh('pkill', '-f', 'eu.fbk.msclogger.' + 'Standalone' + 'Proxy')
    time.sleep(1)
    proxy = subprocess.Popen([JAVA, '-cp', JAR, 'eu.fbk.msclogger.' + 'Standalone' + 'Proxy', f'runs/{name}/config.json'],
                             cwd=ROOT, stdout=open(os.path.join(d, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)
    wait_tcp(8081)
    wait_tcp(8082)
    with open(os.path.join(d, 'app.log'), 'w') as log:
        ok = start_app(image, log) if fresh else wait_http(5050, '/login')
    setup_realm.events(CLIENT_ID)
    out = sh(DRIVER_PY, os.path.join(APPS, 'app_flow.py'), '--proxy', 'http://127.0.0.1:8081',
             '--start', 'http://localhost:5050/login', '--callback-path', CB, *opts)
    open(os.path.join(d, 'browser.log'), 'w').write(('' if ok else 'APP NOT READY\n') + out.stdout + out.stderr[-1500:])
    time.sleep(1)
    json.dump(setup_realm.events(CLIENT_ID), open(os.path.join(d, 'idp-events.json'), 'w'))
    open(os.path.join(d, 'app.log'), 'a').write(sh('docker', 'logs', '--tail', '30', 'msc-app').stderr[-4000:])
    proxy.terminate()
    sh('pkill', '-f', 'eu.fbk.msclogger.' + 'Standalone' + 'Proxy')


if '--register' in sys.argv:
    tok = setup_realm.admin()
    body = {'clientId': CLIENT_ID, 'name': CLIENT_ID, 'enabled': True, 'protocol': 'openid-connect',
            'standardFlowEnabled': True, 'implicitFlowEnabled': False, 'directAccessGrantsEnabled': False,
            'serviceAccountsEnabled': False, 'publicClient': False, 'secret': SECRET, 'redirectUris': [REDIRECT],
            'webOrigins': ['http://localhost:5050'], 'rootUrl': 'http://localhost:5050'}
    status, _ = setup_realm.call('POST', '/admin/realms/msc-study/clients', body, tok)
    if status == 409:
        _, found = setup_realm.call('GET', '/admin/realms/msc-study/clients?clientId=' + CLIENT_ID, token=tok)
        status, _ = setup_realm.call('PUT', '/admin/realms/msc-study/clients/' + found[0]['id'], dict(found[0], **body), tok)
        print(CLIENT_ID, 'updated' if status == 204 else f'HTTP {status}')
    else:
        print(CLIENT_ID, 'created' if status == 201 else f'HTTP {status}')
    raise SystemExit(0)

if '--smoke' in sys.argv:
    for version, image in VERSIONS.items():
        run(image, 'smoke-' + version, [], True)
        d = os.path.join(ROOT, 'runs', 'smoke-' + version)
        print('==', version)
        print(open(os.path.join(d, 'browser.log')).read().rstrip())
        print('-- IdP event log:', json.load(open(os.path.join(d, 'idp-events.json'))))
        ev = os.path.join(d, 'events.jsonl')
        print('-- captured events:', sum(1 for _ in open(ev)) if os.path.exists(ev) else 'none')
        stop_app()
    raise SystemExit(0)

REUSE = '--reuse' in sys.argv
runs = []
for version, image in VERSIONS.items():
    fresh = True
    for scen, opts in SCENARIOS.items():
        for k in range(1, REPS + 1):
            name = f'{version}-{scen}-{k}'
            d = os.path.join(ROOT, 'runs', name)
            if not (REUSE and os.path.exists(os.path.join(d, 'idp-events.json'))):
                run(image, name, opts, fresh)
                fresh = False
            blog = open(os.path.join(d, 'browser.log')).read()
            oc = [ln for ln in blog.splitlines() if ln.startswith('outcome:')]
            runs.append(dict(version=version, scenario=scen, run=name, outcome=oc[-1] if oc else 'no outcome',
                             idp_events=json.load(open(os.path.join(d, 'idp-events.json')))))
    stop_app()

out = os.path.join(HERE, OUT + '-checker.json')
subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', os.path.join('runs', '_model', 'model.json')]
               + [os.path.join('runs', r['run'], 'events.jsonl') for r in runs] + ['--json', out],
               check=True, stdout=subprocess.DEVNULL, cwd=ROOT)
codes = {os.path.basename(os.path.dirname(x['run'])): sorted({v['code'] for v in x['violations']}) for x in json.load(open(out))}
FAULT = ('state-forged', 'state-removed')
for r in runs:
    r['checker'] = codes[r['run']]
    r['token_request'] = bool(r['idp_events'])
    vuln = r['version'].endswith('1.6.1')
    r['P1'] = r['token_request'] == (r['scenario'] not in FAULT or vuln)
    r['P2'] = ('constraint:C7' in r['checker']) == (r['scenario'] in FAULT and vuln)
    r['P3'] = ('constraint:C7' in r['checker']) == (r['scenario'] in FAULT and r['token_request'])
    if FIXED:   # the second configuration showed that a removed state fails in both releases before any token request
        exp = r['scenario'] == 'conforming' or (r['scenario'] == 'state-forged' and vuln)
        r['P1'] = r['token_request'] == exp
        r['P2'] = ('constraint:C7' in r['checker']) == (r['scenario'] == 'state-forged' and vuln)
        r['P4'] = ('Login completed' in r['outcome']) == exp
json.dump(runs, open(os.path.join(HERE, OUT + '-report.json'), 'w'), indent=1)

lines = ['# better-auth 1.6.1 (GHSA-wxw3-q3m9-c3jr) and 1.6.2 (fixed) as Clients on Keycloak 26.4.0'
         + (', state kept in a cookie' if COOKIE else ''), '',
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
          f"| P1: a token request follows a forged or removed state exactly with 1.6.1 (IdP log) | {sum(r['P1'] for r in runs)}/{len(runs)} |",
          f"| P2: C7 reported exactly in the runs of 1.6.1 with a forged or removed state | {sum(r['P2'] for r in runs)}/{len(runs)} |",
          f"| P3: C7 reported iff the IdP log shows a code-to-token event after a forged or removed state | {sum(r['P3'] for r in runs)}/{len(runs)} |"]
if FIXED:
    lines[-3:-1] = [f"| P1: a token request follows exactly the conforming logins and, with 1.6.1, a forged state (IdP log) | {sum(r['P1'] for r in runs)}/{len(runs)} |",
                    f"| P2: C7 reported exactly in the runs of 1.6.1 with a forged state | {sum(r['P2'] for r in runs)}/{len(runs)} |"]
    lines.append(f"| P4: the login completes (the browser lands on a session) exactly in conforming runs and, with 1.6.1, after a forged state | {sum(r['P4'] for r in runs)}/{len(runs)} |")
open(os.path.join(HERE, OUT + '-results.md'), 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
