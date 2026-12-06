"""Known vulnerability in unmodified third-party software: python-social-auth (social-auth-core) 6.1.1
(CVE-2026-115910, GHSA-h2r5-x5m7-3935) and 6.2.0 (fixed). The same Client
(clients/social_auth_django, a Django project that uses social-auth as an OIDC Relying Party) runs on both
versions as a confidential Client of the local Keycloak, through the MSC Logger proxy. MSC Checker uses the
reference model reference-oidc-code-confidential-nonce-appaccess.json, which adds to the nonce model the
access to the application (T6) and C9, the nonce analogue of C7. See README-social-auth.md.

The distinguishing scenario is 'nonce-foreign-valid', the authorization code injection of the advisory: the
attacker completes the callback with their own (valid) state but the victim's authorization code. The victim's
code was obtained from a separate login that the Client never completed (--capture-code), so it is unredeemed;
that login left the victim's nonce in the shared Association table. Keycloak returns an ID Token that carries
the victim's nonce; before 6.2.0 the Client accepts it (the nonce is looked up in the shared table, not bound
to the session) and reaches the application; 6.2.0 binds the nonce to the session and rejects it after the
token exchange, so it does not reach the application. Both versions exchange the code, so the IdP event log
does not separate them: the access to the application (T6), observed by the browser, does, and C9 reports it.

Usage: python3 evaluation/social_auth_eval.py [--smoke] [--reuse]
"""
import json, os, re, subprocess, sys, time, urllib.request, urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, '..', 'msc-drawer-conformance-apps'))
import setup_realm  # noqa: E402

APPS = os.path.join(ROOT, '..', 'msc-drawer-conformance-apps')
DRIVER_PY = os.path.join(ROOT, '..', 'msc-drawer-conformance-clients', '.venv', 'bin', 'python')
TOOL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2')
JH = os.environ.get('JAVA_HOME') or subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip()
JAVA = os.path.join(JH, 'bin', 'java')
JAR = os.path.join(TOOL, 'msc-logger-2.jar')
MODEL = os.path.join(TOOL, 'config', 'reference-oidc-code-confidential-nonce-appaccess.json')
CLIENT_DIR = os.path.join(ROOT, 'clients', 'social_auth_django')
ISSUER = 'http://localhost:8080/realms/msc-study'
START = 'http://localhost:5050/begin/oidc-kc/'
CALLBACK = '/complete/oidc-kc/'
CLIENT_ID = 'msc-rp-django'
REDIRECT = 'http://localhost:5050/complete/oidc-kc/'
VERSIONS = {'socialauth-6.1.1': '.venv-socialauth-611', 'socialauth-6.2.0': '.venv-socialauth-620'}
SCENARIOS = {'conforming': [], 'nonce-foreign-valid': ['FOREIGN_CODE'],
             'code-forged': ['--set-code', 'forged-code-value'], 'code-removed': ['--drop-param', 'code']}
REPS = 5


def register_client():
    tok = setup_realm.admin()
    c = {'clientId': CLIENT_ID, 'name': CLIENT_ID, 'enabled': True, 'protocol': 'openid-connect',
         'standardFlowEnabled': True, 'implicitFlowEnabled': False, 'directAccessGrantsEnabled': False,
         'serviceAccountsEnabled': False, 'publicClient': False, 'secret': setup_realm.ENV['RP_CLIENT_SECRET'],
         'redirectUris': [REDIRECT, REDIRECT.rstrip('/')], 'webOrigins': ['http://localhost:5050'],
         'rootUrl': 'http://localhost:5050', 'attributes': {'pkce.code.challenge.method': ''}}
    setup_realm.call('POST', '/admin/realms/msc-study/clients', c, tok)


def kill_port(port):
    out = subprocess.run(['lsof', '-ti', f'tcp:{port}', '-sTCP:LISTEN'], capture_output=True, text=True).stdout
    for p in out.split():
        subprocess.run(['kill', p])


def wait(port, tries=60):
    for _ in range(tries):
        try:
            urllib.request.urlopen(f'http://127.0.0.1:{port}/', timeout=2)
            return True
        except urllib.error.HTTPError:
            return True
        except Exception:
            time.sleep(0.5)
    return False


def driver(d, logname, proxy, extra):
    env = dict(os.environ)
    cmd = [DRIVER_PY, os.path.join(APPS, 'app_flow.py'), '--start', START, '--callback-path', CALLBACK]
    if proxy:
        cmd += ['--proxy', 'http://127.0.0.1:8081']
    cmd += extra
    out = subprocess.run(cmd, capture_output=True, text=True, env=env)
    open(os.path.join(d, logname), 'w').write(out.stdout + '\n--stderr--\n' + out.stderr[-1500:])
    return out.stdout


def foreign_code(d):
    """A separate, uncompleted login (direct, not through the proxy): it stores the victim nonce in the
    shared Association table and yields a fresh, unredeemed authorization code."""
    out = driver(d, 'victim.log', False, ['--capture-code'])
    m = re.search(r'captured-code:\s*(\S+)', out)
    return m.group(1) if m else None


def run(venv, name, scenario, opts):
    d = os.path.join(ROOT, 'runs', name)
    os.makedirs(d, exist_ok=True)
    for f in ('events.jsonl', 'idp-events.json'):
        p = os.path.join(d, f)
        if os.path.exists(p):
            os.remove(p)
    cfg = json.load(open(os.path.join(ROOT, 'config', 'oidc-keycloak-socialauth.json')))
    cfg['webapp'] = ''
    cfg['eventLog'] = f'runs/{name}/events.jsonl'
    json.dump(cfg, open(os.path.join(d, 'config.json'), 'w'), indent=1)
    for p in (8081, 8082, 5050):
        kill_port(p)
    time.sleep(1)
    db = os.path.join(d, 'db.sqlite3')
    if os.path.exists(db):
        os.remove(db)
    py = os.path.join(ROOT, venv, 'bin', 'python')
    base_env = dict(os.environ, DJANGO_DB=db, CLIENT_ID=CLIENT_ID, OIDC_ENDPOINT=ISSUER,
                    CLIENT_SECRET=setup_realm.ENV['RP_CLIENT_SECRET'])
    subprocess.run([py, 'manage.py', 'migrate', '--noinput'], cwd=CLIENT_DIR, env=base_env,
                   stdout=open(os.path.join(d, 'migrate.log'), 'w'), stderr=subprocess.STDOUT, check=True)
    proxy = subprocess.Popen([JAVA, '-cp', JAR, 'eu.fbk.msclogger.StandaloneProxy', f'runs/{name}/config.json'],
                             cwd=ROOT, stdout=open(os.path.join(d, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)
    srv_env = dict(base_env, HTTP_PROXY='http://127.0.0.1:8082', http_proxy='http://127.0.0.1:8082',
                   NO_PROXY='', no_proxy='')
    client = subprocess.Popen([py, 'manage.py', 'runserver', '127.0.0.1:5050', '--noreload'], cwd=CLIENT_DIR,
                              env=srv_env, stdout=open(os.path.join(d, 'client.out'), 'w'), stderr=subprocess.STDOUT)
    time.sleep(2)
    ok = wait(5050)
    drv_opts = list(opts)
    if drv_opts and drv_opts[0] == 'FOREIGN_CODE':
        code = foreign_code(d)
        drv_opts = ['--inject-code', code] if code else []
        open(os.path.join(d, 'foreign-code.txt'), 'w').write(code or 'NONE')
    setup_realm.events(CLIENT_ID)
    stdout = driver(d, 'browser.log', True, drv_opts)
    if not ok:
        open(os.path.join(d, 'browser.log'), 'a').write('\nCLIENT NOT READY\n')
    time.sleep(1)
    json.dump(setup_realm.events(CLIENT_ID), open(os.path.join(d, 'idp-events.json'), 'w'))
    client.terminate()
    proxy.terminate()
    for p in (8081, 8082, 5050):
        kill_port(p)
    return stdout


if '--smoke' in sys.argv:
    register_client()
    for version, venv in VERSIONS.items():
        for scen in ('conforming', 'nonce-foreign-valid'):
            name = 'smoke-' + version + '-' + scen
            run(venv, name, scen, SCENARIOS[scen])
            d = os.path.join(ROOT, 'runs', name)
            print('==', version, scen)
            print(open(os.path.join(d, 'browser.log')).read().rstrip()[-600:])
            print('-- IdP event log:', json.load(open(os.path.join(d, 'idp-events.json'))))
            ev = os.path.join(d, 'events.jsonl')
            print('-- captured events:', sum(1 for _ in open(ev)) if os.path.exists(ev) else 'none')
            if os.path.exists(ev):
                out = subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', MODEL,
                                      os.path.join('runs', name, 'events.jsonl'), '--json', '/tmp/sc.json'],
                                     cwd=ROOT, capture_output=True, text=True)
                j = json.load(open('/tmp/sc.json'))
                print('-- checker:', sorted({v['code'] for v in j[0]['violations']}))
    raise SystemExit(0)

register_client()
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
            app_access = 'user=' in blog
            runs.append(dict(version=version, scenario=scen, run=name, app_access=app_access,
                             idp_events=json.load(open(os.path.join(d, 'idp-events.json')))))

out = os.path.join(HERE, 'social-auth-checker.json')
subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', MODEL]
               + [os.path.join('runs', r['run'], 'events.jsonl') for r in runs] + ['--json', out],
               check=True, stdout=subprocess.DEVNULL, cwd=ROOT)
codes = {os.path.basename(os.path.dirname(x['run'])): sorted({v['code'] for v in x['violations']}) for x in json.load(open(out))}
for r in runs:
    r['checker'] = codes[r['run']]
    r['token_request'] = bool(r['idp_events'])
    vuln = r['version'].endswith('6.1.1')
    expect_app = (r['scenario'] == 'conforming') or (r['scenario'] == 'nonce-foreign-valid' and vuln)
    c8 = 'constraint:C8' in r['checker']
    c9 = 'constraint:C9' in r['checker']
    r['P1'] = r['app_access'] == expect_app
    r['P2'] = c9 == (r['scenario'] == 'nonce-foreign-valid' and vuln)
    r['P3'] = c9 == (c8 and r['app_access'])
json.dump(runs, open(os.path.join(HERE, 'social-auth-report.json'), 'w'), indent=1)

lines = ['# python-social-auth 6.1.1 (CVE-2026-115910) and 6.2.0 (fixed) as Clients on Keycloak 26.4.0', '',
         f'{len(runs)} runs: 2 versions x {len(SCENARIOS)} scenarios x {REPS}. '
         'Oracle: the access to the application observed by the browser (user=...), and the Keycloak event log.',
         'Authorization code injection on a cache/table-backed nonce (the configuration the advisory concerns).', '',
         '| Version | Scenario | Code-to-token (IdP log) | Reached the application | Deviations reported by MSC Checker |',
         '|---|---|---|---|---|']
for version in VERSIONS:
    for scen in SCENARIOS:
        rs = [r for r in runs if r['version'] == version and r['scenario'] == scen]

        def col(f):
            return ' / '.join(sorted({f(r) for r in rs}))
        lines.append(f"| {version} | {scen} | {col(lambda r: ', '.join(r['idp_events']) or 'none')} | "
                     f"{col(lambda r: 'yes' if r['app_access'] else 'no')} | "
                     f"{col(lambda r: ', '.join(r['checker']) or 'none')} |")
lines += ['', '| Prediction fixed before the runs | Runs in agreement / runs |', '|---|---|',
          f"| P1: the Client reaches the application exactly in conforming (both) and nonce-foreign-valid with 6.1.1 | {sum(r['P1'] for r in runs)}/{len(runs)} |",
          f"| P2: C9 reported exactly in the runs of 6.1.1 with the foreign valid nonce | {sum(r['P2'] for r in runs)}/{len(runs)} |",
          f"| P3: C9 reported iff the ID Token nonce mismatches (C8) and the Client reached the application | {sum(r['P3'] for r in runs)}/{len(runs)} |"]
open(os.path.join(HERE, 'social-auth-results.md'), 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
