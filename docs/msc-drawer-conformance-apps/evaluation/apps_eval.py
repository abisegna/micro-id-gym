"""Logins on Keycloak 26 with Clients that are unmodified open-source applications (oauth2-proxy, Grafana, Gitea) or
are built on three OIDC libraries for Node.js, checked with the reference model and MSC Checker unchanged.

Each Client runs in a container. A port forwarder in the same network namespace sends what the Client addresses to
localhost:8080 to the Client listener of MSC Logger, which forwards it to Keycloak: the Client needs no proxy setting.
For each Client, the configuration of Phase 1 lists its own login and callback paths, and the constraint C1 of the model
its registered redirection URI; nothing else changes.

The outcome of each run is read from the event log of Keycloak (CODE_TO_TOKEN, CODE_TO_TOKEN_ERROR), which does not
depend on MSC Logger, on MSC Checker, or on the Client. Fixed before the runs:
  H1  in a conforming login, MSC Checker reports no deviation (any deviation reported is then inspected by hand);
  H2  C7 is reported exactly in the runs whose IdP log shows a successful code-to-token exchange after a forged or
      removed state;
  H3  T4 is reported missing exactly in the runs whose IdP log shows no code-to-token event.

Usage: python3 evaluation/apps_eval.py [--reuse] [--smoke] [--only CLIENT,...]   (needs Keycloak 26, Docker, JAVA_HOME)
Writes evaluation/apps-results.md and evaluation/apps-report.json.
"""
import base64, json, os, socket, subprocess, sys, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
import setup_realm
KC = os.path.join(ROOT, '..', 'msc-drawer-conformance-keycloak')
TOOL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2')
JAVA = os.path.join(os.environ.get('JAVA_HOME') or subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
JAR = os.path.join(TOOL, 'msc-logger-2.jar')
MODEL = os.path.join(TOOL, 'config', 'reference-oidc-code-confidential.json')
PY = os.path.join(ROOT, '..', 'msc-drawer-conformance-clients', '.venv', 'bin', 'python')
SECRET = setup_realm.ENV['RP_CLIENT_SECRET']
ISSUER = 'http://localhost:8080/realms/msc-study'
OIDC = ISSUER + '/protocol/openid-connect'
REPS = 5
NODE = dict(kind='library', image='node:24-bookworm', client_id='msc-rp', port=5050, cport=5050, start='/login', cb='/cb',
            ready='/', env={'CLIENT_SECRET': SECRET}, volume=True)
CLIENTS = {
    'oauth2-proxy': dict(kind='application', image='quay.io/oauth2-proxy/oauth2-proxy:v7.9.0', client_id='msc-oauth2-proxy',
                         port=4180, cport=4180, start='/oauth2/start', cb='/oauth2/callback', ready='/ping', env={
        'OAUTH2_PROXY_PROVIDER': 'oidc', 'OAUTH2_PROXY_OIDC_ISSUER_URL': ISSUER, 'OAUTH2_PROXY_CLIENT_ID': 'msc-oauth2-proxy',
        'OAUTH2_PROXY_CLIENT_SECRET': SECRET, 'OAUTH2_PROXY_COOKIE_SECRET': base64.urlsafe_b64encode(os.urandom(32)).decode(),
        'OAUTH2_PROXY_COOKIE_SECURE': 'false', 'OAUTH2_PROXY_EMAIL_DOMAINS': '*', 'OAUTH2_PROXY_UPSTREAMS': 'static://200',
        'OAUTH2_PROXY_HTTP_ADDRESS': '0.0.0.0:4180', 'OAUTH2_PROXY_REDIRECT_URL': 'http://localhost:4180/oauth2/callback',
        'OAUTH2_PROXY_SKIP_PROVIDER_BUTTON': 'true'}),
    'grafana': dict(kind='application', image='grafana/grafana:12.0.0', client_id='msc-grafana', port=3000, cport=3000,
                    start='/login/generic_oauth', cb='/login/generic_oauth', ready='/api/health', env={
        'GF_SERVER_ROOT_URL': 'http://localhost:3000', 'GF_AUTH_GENERIC_OAUTH_ENABLED': 'true',
        'GF_AUTH_GENERIC_OAUTH_CLIENT_ID': 'msc-grafana', 'GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET': SECRET,
        'GF_AUTH_GENERIC_OAUTH_SCOPES': 'openid profile email', 'GF_AUTH_GENERIC_OAUTH_AUTH_URL': OIDC + '/auth',
        'GF_AUTH_GENERIC_OAUTH_TOKEN_URL': OIDC + '/token', 'GF_AUTH_GENERIC_OAUTH_API_URL': OIDC + '/userinfo',
        'GF_ANALYTICS_REPORTING_ENABLED': 'false', 'GF_ANALYTICS_CHECK_FOR_UPDATES': 'false',
        'GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES': 'false'}),
    'gitea': dict(kind='application', image='gitea/gitea:1.24', client_id='msc-gitea', port=3001, cport=3000,
                  start='/user/oauth2/keycloak', cb='/user/oauth2/keycloak/callback', ready='/api/healthz', env={
        'GITEA__security__INSTALL_LOCK': 'true', 'GITEA__server__ROOT_URL': 'http://localhost:3001/',
        'GITEA__database__DB_TYPE': 'sqlite3', 'GITEA__oauth2_client__ENABLE_AUTO_REGISTRATION': 'true'},
        after=['docker', 'exec', '-u', 'git', 'msc-app', 'gitea', 'admin', 'auth', 'add-oauth', '--name', 'keycloak',
               '--provider', 'openidConnect', '--key', 'msc-gitea', '--secret', SECRET,
               '--auto-discover-url', ISSUER + '/.well-known/openid-configuration']),
    'openid-client': dict(NODE, cmd=['node', 'openid_client.mjs']),
    'passport-openidconnect': dict(NODE, cmd=['node', 'passport_oidc.mjs']),
    'express-openid-connect': dict(NODE, cmd=['node', 'express_oidc.mjs']),
    # added after the first six: plain OAuth 2.0, default configuration of the library, checked with the OAuth model
    'passport-oauth2': dict(NODE, cmd=['node', 'passport_oauth2.mjs'], model=os.path.join(KC, 'evaluation', 'reference-oauth-code-confidential.json')),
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
    sh('docker', 'rm', '-f', 'msc-app', 'msc-net')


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
    envfile = os.path.join(ROOT, '.env.' + name)
    with open(envfile, 'w') as f:
        f.writelines(f'{k}={v}\n' for k, v in c['env'].items())
    cmd = ['docker', 'run', '-d', '--name', 'msc-app', '--network', 'container:msc-net', '--env-file', envfile]
    if c.get('volume'):
        cmd += ['-v', os.path.join(ROOT, 'node') + ':/app', '-w', '/app']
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
    out = sh(PY, 'app_flow.py', '--proxy', 'http://127.0.0.1:8081', '--start', f"http://localhost:{c['port']}{c['start']}",
             '--callback-path', c['cb'], *opts, cwd=ROOT)
    open(os.path.join(d, 'browser.log'), 'w').write(('' if ok else 'APPLICATION NOT READY\n') + out.stdout + out.stderr[-1500:])
    time.sleep(1)
    json.dump(setup_realm.events(c['client_id']), open(os.path.join(d, 'idp-events.json'), 'w'))
    proxy.terminate(); stop_logger()


ONLY = sys.argv[sys.argv.index('--only') + 1].split(',') if '--only' in sys.argv else None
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
    out = os.path.join(HERE, f'apps-checker-{name}.json')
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
    json.dump(runs, open(os.path.join(HERE, 'apps-report.json'), 'w'), indent=1)

lines = ['# Logins on Keycloak 26 with unmodified applications and Node.js libraries as Clients', '',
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
    open(os.path.join(HERE, 'apps-results.md'), 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
