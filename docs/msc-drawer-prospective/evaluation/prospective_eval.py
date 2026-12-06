"""Prospective test of MSC Checker, frozen, on unmodified open-source applications that were not used in any earlier
experiment. Same harness, scenarios, hypotheses and reference model as ../msc-drawer-conformance-apps; see README.md.

Usage: python3 evaluation/prospective_eval.py [--register] [--reuse] [--smoke] [--only CLIENT,...]
"""
import base64, json, os, socket, subprocess, sys, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, '..', 'msc-drawer-conformance-apps'))
import setup_realm
KC = os.path.join(ROOT, '..', 'msc-drawer-conformance-keycloak')
TOOL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2')
JAVA = os.path.join(os.environ.get('JAVA_HOME') or subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
JAR = os.path.join(TOOL, 'msc-logger-2.jar')
MODEL = os.path.join(TOOL, 'config', 'reference-oidc-code-confidential.json')
PY = os.path.join(ROOT, '..', 'msc-drawer-conformance-clients', '.venv', 'bin', 'python')
REDIRECTS = {'msc-hedgedoc': 'http://localhost:3000/auth/oauth2/callback', 'msc-vouch': 'http://localhost:9090/auth',
             'msc-gatekeeper': 'http://localhost:3003/oauth/callback', 'msc-tfa': 'http://localhost:4181/_oauth'}
SECRET = setup_realm.ENV['RP_CLIENT_SECRET']
ISSUER = 'http://localhost:8080/realms/msc-study'
OIDC = ISSUER + '/protocol/openid-connect'
REPS = 5
HEX = os.urandom(16).hex()
CLIENTS = {
    'hedgedoc': dict(kind='application', image='quay.io/hedgedoc/hedgedoc:1.12.3', client_id='msc-hedgedoc', port=3000, cport=3000,
                     start='/auth/oauth2', cb='/auth/oauth2/callback', ready='/', db='postgres:11', env={
        'CMD_DB_URL': f'postgres://app:{HEX}@127.0.0.1:5432/app', 'CMD_DOMAIN': 'localhost', 'CMD_PORT': '3000', 'CMD_URL_ADDPORT': 'true',
        'CMD_PROTOCOL_USESSL': 'false', 'CMD_SESSION_SECRET': HEX, 'CMD_ALLOW_ANONYMOUS': 'false', 'CMD_EMAIL': 'false',
        'CMD_OAUTH2_PROVIDERNAME': 'Keycloak', 'CMD_OAUTH2_CLIENT_ID': 'msc-hedgedoc', 'CMD_OAUTH2_CLIENT_SECRET': SECRET,
        'CMD_OAUTH2_AUTHORIZATION_URL': OIDC + '/auth', 'CMD_OAUTH2_TOKEN_URL': OIDC + '/token',
        'CMD_OAUTH2_USER_PROFILE_URL': OIDC + '/userinfo', 'CMD_OAUTH2_SCOPE': 'openid email profile',
        'CMD_OAUTH2_USER_PROFILE_USERNAME_ATTR': 'preferred_username', 'CMD_OAUTH2_USER_PROFILE_DISPLAY_NAME_ATTR': 'name',
        'CMD_OAUTH2_USER_PROFILE_EMAIL_ATTR': 'email'}),
    'vouch-proxy': dict(kind='application', image='quay.io/vouch/vouch-proxy:0.51.0', client_id='msc-vouch', port=9090, cport=9090,
                        start='/login', start_query='?url=http://localhost:9090/validate', cb='/auth', ready='/healthcheck', env={
        'VOUCH_PORT': '9090', 'VOUCH_LISTEN': '0.0.0.0', 'VOUCH_ALLOWALLUSERS': 'true', 'VOUCH_COOKIE_SECURE': 'false',
        'VOUCH_COOKIE_DOMAIN': 'localhost', 'VOUCH_JWT_SECRET': HEX + HEX, 'OAUTH_PROVIDER': 'oidc', 'OAUTH_CLIENT_ID': 'msc-vouch',
        'OAUTH_CLIENT_SECRET': SECRET, 'OAUTH_AUTH_URL': OIDC + '/auth', 'OAUTH_TOKEN_URL': OIDC + '/token',
        'OAUTH_USER_INFO_URL': OIDC + '/userinfo', 'OAUTH_CALLBACK_URL': 'http://localhost:9090/auth',
        'OAUTH_SCOPES': 'openid,email,profile'}),
    'gatekeeper': dict(kind='application', image='quay.io/gogatekeeper/gatekeeper:5.1.0', client_id='msc-gatekeeper', port=3003, cport=3000,
                       start='/oauth/authorize', driver_start='/', cb='/oauth/callback', ready='/oauth/health', env={'PROXY_CLIENT_SECRET': SECRET, 'PROXY_ENCRYPTION_KEY': HEX},
                       cmd=['--discovery-url=' + ISSUER, '--client-id=msc-gatekeeper', '--listen=0.0.0.0:3000',
                            '--redirection-url=http://localhost:3003', '--upstream-url=http://127.0.0.1:9', '--secure-cookie=false', '--enable-default-deny=true', '--enable-default-deny-strict=false', '--verbose=true']),
    'traefik-forward-auth': dict(kind='application', image='thomseddon/traefik-forward-auth:2.2.0-arm64', client_id='msc-tfa', port=4181,
                                 cport=4181, start='/', cb='/_oauth', ready=None,
                                 driver=['--header', 'X-Forwarded-Proto=http', '--header', 'X-Forwarded-Host=localhost:4181', '--forward-uri'],   # set by the reverse proxy in a deployment
                                 env={
        'DEFAULT_PROVIDER': 'oidc', 'PROVIDERS_OIDC_ISSUER_URL': ISSUER, 'PROVIDERS_OIDC_CLIENT_ID': 'msc-tfa',
        'PROVIDERS_OIDC_CLIENT_SECRET': SECRET, 'SECRET': HEX, 'INSECURE_COOKIE': 'true', 'LOG_LEVEL': 'debug'}),
}
SCENARIOS = {'conforming': [], 'state-forged': ['--tamper-state'], 'state-removed': ['--drop-param', 'state'],
             'code-removed': ['--drop-param', 'code']}


def sh(*cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def stop_logger():
    for pat in ('eu.fbk.msclogger.StandaloneProxy', 'rp/rp.py', 'clients/.*_client.py'):
        sh('pkill', '-f', pat)
    time.sleep(1)


def stop_app():
    sh('docker', 'rm', '-f', 'msc-app', 'msc-db', 'msc-net')


def wait(port, path=None, tries=90):
    for _ in range(tries):
        try:
            if path is None:
                socket.create_connection(('127.0.0.1', port), timeout=2).close(); return True
            if urllib.request.urlopen(f'http://localhost:{port}{path}', timeout=3).status < 500:
                return True
        except urllib.error.HTTPError as e:
            if e.code < 500:
                return True
        except Exception:
            pass
        time.sleep(1)
    return False


def start_app(name, c, log):
    """Starts the port forwarder and the Client; the Client listener of MSC Logger must already be up."""
    stop_app()
    sh('docker', 'run', '-d', '--name', 'msc-net', '-p', f"127.0.0.1:{c['port']}:{c['cport']}", 'alpine/socat:1.8.0.3',
       'TCP-LISTEN:8080,fork,reuseaddr,bind=127.0.0.1', 'TCP:host.docker.internal:8082')
    if c.get('db'):                  # database of the application, in the same network namespace
        sh('docker', 'run', '-d', '--name', 'msc-db', '--network', 'container:msc-net', '-e', 'POSTGRES_USER=app', '-e', 'POSTGRES_PASSWORD=' + HEX,
           '-e', 'POSTGRES_DB=app', c['db'])
        time.sleep(12)
    envfile = os.path.join(ROOT, '.env.' + name)
    with open(envfile, 'w') as f:
        f.writelines(f'{k}={v}\n' for k, v in c['env'].items())
    cmd = ['docker', 'run', '-d', '--name', 'msc-app', '--network', 'container:msc-net', '--env-file', envfile]
    if c.get('volume'):
        pass
    r = sh(*(cmd + [c['image']] + c.get('cmd', [])))
    ok = wait(c['port'], c['ready'])
    if ok and c.get('after'):
        a = sh(*c['after'])
        ok = a.returncode == 0
        log.write('set-up command: ' + ('ok' if ok else 'failed') + '\n')
    log.write(f"application {'ready' if ok else 'NOT READY'}\n")
    os.remove(envfile)
    return ok


def configs(name, c, run):
    """Configuration of Phases 1 and 2 and reference model for this Client: only its endpoints and redirection URI change."""
    cfg = json.load(open(os.path.join(KC, 'config', 'oidc-keycloak.json')))
    cfg['webapp'] = ''; cfg['eventLog'] = f'runs/{run}/events.jsonl'
    host = f"localhost:{c['port']}"
    for e in cfg['endpoints']:
        if e['actor'] == 'Client':
            e['host'] = host; e['path'] = c['start'] if e['path'] == '/login' else c['cb']
    if c['start'] == c['cb']:        # one path for the start of the login and for the callback: listed once
        seen, eps = set(), []
        for e in cfg['endpoints']:
            k = (e['actor'], e['path'])
            if k not in seen:
                seen.add(k); eps.append(e)
        cfg['endpoints'] = eps
    labels = []
    for l in cfg['labels']:
        if l.get('path') == '/cb':
            if c['start'] == c['cb']:   # the callback is the request to that path that carries a code or a state
                labels += [dict(l, path=c['cb'], requiredParams=['code']), dict(l, path=c['cb'], requiredParams=['state'])]
            else:
                labels.append(dict(l, path=c['cb']))
        elif l.get('path') == '/login':
            labels.append(dict(l, path=c['start']))
        else:
            labels.append(l)
    cfg['labels'] = labels
    json.dump(cfg, open(os.path.join(ROOT, 'runs', run, 'config.json'), 'w'), indent=1)
    model = open(c.get('model', MODEL)).read().replace('http://localhost:5050/cb', f"http://{host}{c['cb']}")
    os.makedirs(os.path.join(ROOT, 'runs', '_models'), exist_ok=True)
    open(os.path.join(ROOT, 'runs', '_models', name + '.json'), 'w').write(model)


def run(name, c, run_name, opts, fresh_app):
    d = os.path.join(ROOT, 'runs', run_name)
    os.makedirs(d, exist_ok=True)
    for f in ('events.jsonl', 'idp-events.json'):
        if os.path.exists(os.path.join(d, f)):
            os.remove(os.path.join(d, f))
    configs(name, c, run_name)
    stop_logger()
    proxy = subprocess.Popen([JAVA, '-cp', JAR, 'eu.fbk.msclogger.StandaloneProxy', f'runs/{run_name}/config.json'], cwd=ROOT,
                             stdout=open(os.path.join(d, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)
    wait(8081); wait(8082)
    with open(os.path.join(d, 'app.log'), 'w') as log:
        ok = start_app(name, c, log) if fresh_app else wait(c['port'], c['ready'], 20)
    setup_realm.events(c['client_id'])                       # clear the event log of the IdP
    out = sh(PY, os.path.join(ROOT, '..', 'msc-drawer-conformance-apps', 'app_flow.py'), '--proxy', 'http://127.0.0.1:8081', '--start', f"http://localhost:{c['port']}{c.get('driver_start', c['start'])}{c.get('start_query', '')}",
             *c.get('driver', []),
             '--callback-path', c['cb'], *opts, cwd=ROOT)
    open(os.path.join(d, 'browser.log'), 'w').write(('' if ok else 'APPLICATION NOT READY\n') + out.stdout + out.stderr[-1500:])
    time.sleep(1)
    json.dump(setup_realm.events(c['client_id']), open(os.path.join(d, 'idp-events.json'), 'w'))
    open(os.path.join(d, 'app.log'), 'a').write(sh('docker', 'logs', '--tail', '40', 'msc-app').stderr[-6000:] + sh('docker', 'logs', '--tail', '40', 'msc-app').stdout[-6000:])
    proxy.terminate(); stop_logger()


ONLY = sys.argv[sys.argv.index('--only') + 1].split(',') if '--only' in sys.argv else None
if '--register' in sys.argv:   # one confidential Client for each application at the local Keycloak; idempotent
    tok = setup_realm.admin()
    for cid, uri in REDIRECTS.items():
        base = uri.split('/', 3)[0] + '//' + uri.split('/')[2]
        body = {'clientId': cid, 'name': cid, 'enabled': True, 'protocol': 'openid-connect', 'standardFlowEnabled': True,
                'implicitFlowEnabled': False, 'directAccessGrantsEnabled': False, 'serviceAccountsEnabled': False,
                'publicClient': False, 'secret': SECRET, 'redirectUris': [uri], 'webOrigins': [base], 'rootUrl': base}
        status, _ = setup_realm.call('POST', '/admin/realms/msc-study/clients', body, tok)
        if status == 409:            # already present: align its redirection URI
            _, found = setup_realm.call('GET', '/admin/realms/msc-study/clients?clientId=' + cid, token=tok)
            status, _ = setup_realm.call('PUT', '/admin/realms/msc-study/clients/' + found[0]['id'], dict(found[0], **body), tok)
            print(cid, 'updated' if status == 204 else f'HTTP {status}')
        else:
            print(cid, 'created' if status == 201 else f'HTTP {status}')
    raise SystemExit(0)

if '--smoke' in sys.argv:      # one conforming login for each Client, to test the set-up: no check
    for name, c in CLIENTS.items():
        if ONLY and name not in ONLY:
            continue
        run(name, c, 'smoke-' + name, [], True)
        d = os.path.join(ROOT, 'runs', 'smoke-' + name)
        print('==', name); print(open(os.path.join(d, 'app.log')).read().rstrip()); print(open(os.path.join(d, 'browser.log')).read().rstrip())
        print('-- IdP event log:', json.load(open(os.path.join(d, 'idp-events.json'))))
        stop_app()
    raise SystemExit(0)

if '--probe' in sys.argv:      # names of the parameters of the authorization request of each Client, read from its own
    import urllib.parse       # redirection without MSC Logger labels: the check by hand of the deviations of H1
    out = ['# Parameters of the authorization request of each Client', '',
           'Read from the redirection that the Client returns at the start of the login (names only).', '', '| Client | Parameters |', '|---|---|']
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    for name, c in CLIENTS.items():
        d = os.path.join(ROOT, 'runs', 'smoke-probe'); os.makedirs(d, exist_ok=True)
        configs(name, c, 'smoke-probe'); stop_logger()
        proxy = subprocess.Popen([JAVA, '-cp', JAR, 'eu.fbk.msclogger.StandaloneProxy', 'runs/smoke-probe/config.json'], cwd=ROOT,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wait(8082)
        with open(os.path.join(d, 'app.log'), 'w') as log:
            start_app(name, c, log)
        try:
            urllib.request.build_opener(NoRedirect(), urllib.request.ProxyHandler({})).open(f"http://localhost:{c['port']}{c['start']}", timeout=20)
            loc = ''
        except urllib.error.HTTPError as e:
            loc = e.headers.get('Location', '')
        out.append(f"| {name} | {', '.join(sorted(urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)))} |")
        proxy.terminate(); stop_app()
    stop_logger()
    open(os.path.join(HERE, 'authorization-request-params.md'), 'w').write('\n'.join(out) + '\n'); print('\n'.join(out))
    raise SystemExit(0)

REUSE = '--reuse' in sys.argv
runs = []
for name, c in CLIENTS.items():
    if ONLY and name not in ONLY:
        continue
    fresh = True
    for scen, opts in SCENARIOS.items():
        for k in range(1, REPS + 1):
            r = f'{name}-{scen}-{k}'
            if not (REUSE and os.path.exists(os.path.join(ROOT, 'runs', r, 'idp-events.json'))):
                run(name, c, r, opts, fresh); fresh = False
            d = os.path.join(ROOT, 'runs', r)
            blog = open(os.path.join(d, 'browser.log')).read()
            cb = [l[len('callback: '):] for l in blog.splitlines() if l.startswith('callback: ')]
            runs.append(dict(client=name, kind=c['kind'], scenario=scen, run=r, idp_events=json.load(open(os.path.join(d, 'idp-events.json'))),
                             callback_response=cb[0] if cb else 'no callback'))
    stop_app()

by_client = {}
for name in {r['client'] for r in runs}:
    rs = [r for r in runs if r['client'] == name]
    configs(name, CLIENTS[name], rs[0]['run']) if not os.path.exists(os.path.join(ROOT, 'runs', '_models', name + '.json')) else None
    out = os.path.join(HERE, f'prospective-checker-{name}.json')
    subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', os.path.join('runs', '_models', name + '.json')]
                   + [os.path.join('runs', r['run'], 'events.jsonl') for r in rs] + ['--json', out], check=True, stdout=subprocess.DEVNULL, cwd=ROOT)
    for x in json.load(open(out)):
        by_client[os.path.basename(os.path.dirname(x['run']))] = sorted({v['code'] for v in x['violations']})
FAULT = ('state-forged', 'state-removed')
for r in runs:
    r['checker'] = by_client[r['run']]
    ok = 'CODE_TO_TOKEN' in r['idp_events']
    r['H2'] = ('constraint:C7' in r['checker']) == (r['scenario'] in FAULT and ok)
    r['H3'] = ('missing:T4' in r['checker']) == (not r['idp_events'])
if not ONLY:
    json.dump(runs, open(os.path.join(HERE, 'prospective-report.json'), 'w'), indent=1)

lines = ['# Prospective test: logins on Keycloak 26 with unmodified applications not used before', '',
         f'{len({r["client"] for r in runs})} Clients, {len(SCENARIOS)} scenarios, {REPS} runs each, {len(runs)} runs. '
         'Outcome: read from the event log of Keycloak.', '',
         '| Client | Scenario | Code-to-token events in the IdP log | Response to the callback | Deviations reported by MSC Checker |', '|---|---|---|---|---|']
for name in CLIENTS:
    for scen in SCENARIOS:
        rs = [r for r in runs if r['client'] == name and r['scenario'] == scen]
        if not rs:
            continue
        col = lambda f: ' / '.join(sorted({f(r) for r in rs}))
        lines.append(f"| {name} | {scen} | {col(lambda r: ', '.join(r['idp_events']) or 'none')} | {col(lambda r: r['callback_response'])} | {col(lambda r: ', '.join(r['checker']) or 'none')} |")
conf = [r for r in runs if r['scenario'] == 'conforming']
lines += ['', '| Check fixed before the runs | Runs in agreement / runs |', '|---|---|',
          f"| H1: no deviation reported in a conforming login | {sum(not r['checker'] for r in conf)}/{len(conf)} |",
          f"| H2: C7 reported iff the IdP log shows a successful code-to-token exchange after a forged or removed state | {sum(r['H2'] for r in runs)}/{len(runs)} |",
          f"| H3: T4 missing iff the IdP log shows no code-to-token event | {sum(r['H3'] for r in runs)}/{len(runs)} |"]
if not ONLY:
    open(os.path.join(HERE, 'prospective-results.md'), 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
