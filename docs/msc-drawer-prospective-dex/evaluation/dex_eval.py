"""Second prospective test: the eleven unmodified Clients of ../msc-drawer-conformance-apps and ../msc-drawer-prospective
on Dex 2.41.1 instead of Keycloak, with MSC Checker and the models frozen (commit fcaa97d), the configuration fitted
before the runs, and predictions fixed in predictions.json. See ../README.md.

The harness is that of ../msc-drawer-prospective/evaluation/prospective_eval.py and
../msc-drawer-standard-profile/endpoint_list_eval.py, with these differences, all made before any run of MSC Checker:
  - IdP: Dex at http://localhost:5556/dex (memory storage, local password login, one static client per Client);
  - outcome: read from a second, independent capture, a socat relay with -v between MSC Logger and Dex, which records
    every request to the token endpoint of Dex and its response (Dex has no event log of code exchanges);
  - Phase 1: the Endpoint List and labels of the IdP are those of Dex (config_dex below); those of each Client are as on
    Keycloak, with the longer lists of Vouch Proxy and Gatekeeper and the upstream of Gatekeeper;
  - browser driver: ../app_flow_dex.py (the login form of Dex); Node.js Clients: ../node/*.mjs (Dex URLs).

Usage: python3 evaluation/dex_eval.py [--smoke] [--reuse] [--only CLIENT,...]   (needs Docker and JAVA_HOME; MSC_JAR is
the frozen jar, SHA-256 b188ecdf7171c123...)
"""
import base64, hashlib, json, os, re, socket, subprocess, sys, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DOCS = os.path.dirname(ROOT)
APPS = os.path.join(DOCS, 'msc-drawer-conformance-apps')
KC = os.path.join(DOCS, 'msc-drawer-conformance-keycloak')
JAVA = os.path.join(os.environ.get('JAVA_HOME') or subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
JAR = os.environ.get('MSC_JAR', os.path.join(ROOT, 'frozen', 'msc-logger-2-fcaa97d.jar'))
JAR_SHA = 'b188ecdf7171c123fd9c1c10d4a1dbe756be93af0e0e9f70b1aaede490ee07b2'
MODELS = {'oidc': os.path.join(ROOT, 'frozen', 'reference-oidc-code-confidential.json'),
          'oauth': os.path.join(ROOT, 'frozen', 'reference-oauth-code-confidential.json')}
PY = os.path.join(DOCS, 'msc-drawer-conformance-clients', '.venv', 'bin', 'python')
ENV_KC = dict(l.strip().split('=', 1) for l in open(os.path.join(KC, '.env')) if '=' in l and not l.startswith('#'))
ENV_DEX = dict(l.strip().split('=', 1) for l in open(os.path.join(DOCS, 'msc-drawer-conformance-dex', '.env')) if '=' in l)
SECRET = ENV_KC['RP_CLIENT_SECRET']
ISSUER = 'http://localhost:5556/dex'
REPS = 5
HEX = os.urandom(16).hex()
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
        'GF_AUTH_GENERIC_OAUTH_SCOPES': 'openid profile email', 'GF_AUTH_GENERIC_OAUTH_AUTH_URL': ISSUER + '/auth',
        'GF_AUTH_GENERIC_OAUTH_TOKEN_URL': ISSUER + '/token', 'GF_AUTH_GENERIC_OAUTH_API_URL': ISSUER + '/userinfo',
        'GF_ANALYTICS_REPORTING_ENABLED': 'false', 'GF_ANALYTICS_CHECK_FOR_UPDATES': 'false',
        'GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES': 'false'}),
    'gitea': dict(kind='application', image='gitea/gitea:1.24', client_id='msc-gitea', port=3001, cport=3000,
                  start='/user/oauth2/dex', cb='/user/oauth2/dex/callback', ready='/api/healthz', env={
        'GITEA__security__INSTALL_LOCK': 'true', 'GITEA__server__ROOT_URL': 'http://localhost:3001/',
        'GITEA__database__DB_TYPE': 'sqlite3', 'GITEA__oauth2_client__ENABLE_AUTO_REGISTRATION': 'true'},
        after=['docker', 'exec', '-u', 'git', 'msc-app', 'gitea', 'admin', 'auth', 'add-oauth', '--name', 'dex',
               '--provider', 'openidConnect', '--key', 'msc-gitea', '--secret', SECRET,
               '--auto-discover-url', ISSUER + '/.well-known/openid-configuration']),
    'openid-client': dict(NODE, cmd=['node', 'dex/openid_client.mjs']),
    'passport-openidconnect': dict(NODE, cmd=['node', 'dex/passport_oidc.mjs']),
    'express-openid-connect': dict(NODE, cmd=['node', 'dex/express_oidc.mjs']),
    'passport-oauth2': dict(NODE, cmd=['node', 'dex/passport_oauth2.mjs'], model='oauth'),
    'hedgedoc': dict(kind='application', image='quay.io/hedgedoc/hedgedoc:1.12.3', client_id='msc-hedgedoc', port=3000, cport=3000,
                     start='/auth/oauth2', cb='/auth/oauth2/callback', ready='/', db='postgres:11', env={
        'CMD_DB_URL': f'postgres://app:{HEX}@127.0.0.1:5432/app', 'CMD_DOMAIN': 'localhost', 'CMD_PORT': '3000', 'CMD_URL_ADDPORT': 'true',
        'CMD_PROTOCOL_USESSL': 'false', 'CMD_SESSION_SECRET': HEX, 'CMD_ALLOW_ANONYMOUS': 'false', 'CMD_EMAIL': 'false',
        'CMD_OAUTH2_PROVIDERNAME': 'Dex', 'CMD_OAUTH2_CLIENT_ID': 'msc-hedgedoc', 'CMD_OAUTH2_CLIENT_SECRET': SECRET,
        'CMD_OAUTH2_AUTHORIZATION_URL': ISSUER + '/auth', 'CMD_OAUTH2_TOKEN_URL': ISSUER + '/token',
        'CMD_OAUTH2_USER_PROFILE_URL': ISSUER + '/userinfo', 'CMD_OAUTH2_SCOPE': 'openid email profile',
        'CMD_OAUTH2_USER_PROFILE_ID_ATTR': 'sub', 'CMD_OAUTH2_USER_PROFILE_USERNAME_ATTR': 'name',   # the userinfo of Dex has no preferred_username
        'CMD_OAUTH2_USER_PROFILE_DISPLAY_NAME_ATTR': 'name',
        'CMD_OAUTH2_USER_PROFILE_EMAIL_ATTR': 'email'}),
    'vouch-proxy': dict(kind='application', image='quay.io/vouch/vouch-proxy:0.51.0', client_id='msc-vouch', port=9090, cport=9090,
                        start='/login', start_query='?url=http://localhost:9090/validate', cb='/auth', ready='/healthcheck',
                        extra_endpoints=['/auth/*'], env={
        'VOUCH_PORT': '9090', 'VOUCH_LISTEN': '0.0.0.0', 'VOUCH_ALLOWALLUSERS': 'true', 'VOUCH_COOKIE_SECURE': 'false',
        'VOUCH_COOKIE_DOMAIN': 'localhost', 'VOUCH_JWT_SECRET': HEX + HEX, 'OAUTH_PROVIDER': 'oidc', 'OAUTH_CLIENT_ID': 'msc-vouch',
        'OAUTH_CLIENT_SECRET': SECRET, 'OAUTH_AUTH_URL': ISSUER + '/auth', 'OAUTH_TOKEN_URL': ISSUER + '/token',
        'OAUTH_USER_INFO_URL': ISSUER + '/userinfo', 'OAUTH_CALLBACK_URL': 'http://localhost:9090/auth',
        'OAUTH_SCOPES': 'openid,email,profile'}),
    # Gatekeeper 5.1.0 is not run: it accepts only a discovery URL of Keycloak ("bad discovery url format" with Dex, smoke test)
    'traefik-forward-auth': dict(kind='application', image='thomseddon/traefik-forward-auth:2.2.0-arm64', client_id='msc-tfa', port=4181,
                                 cport=4181, start='/', cb='/_oauth', ready=None,
                                 driver=['--header', 'X-Forwarded-Proto=http', '--header', 'X-Forwarded-Host=localhost:4181', '--forward-uri'],
                                 env={
        'DEFAULT_PROVIDER': 'oidc', 'PROVIDERS_OIDC_ISSUER_URL': ISSUER, 'PROVIDERS_OIDC_CLIENT_ID': 'msc-tfa',
        'PROVIDERS_OIDC_CLIENT_SECRET': SECRET, 'SECRET': HEX, 'INSECURE_COOKIE': 'true', 'LOG_LEVEL': 'debug'}),
}
REDIRECTS = {'msc-oauth2-proxy': 'http://localhost:4180/oauth2/callback', 'msc-grafana': 'http://localhost:3000/login/generic_oauth',
             'msc-gitea': 'http://localhost:3001/user/oauth2/dex/callback', 'msc-rp': 'http://localhost:5050/cb',
             'msc-hedgedoc': 'http://localhost:3000/auth/oauth2/callback', 'msc-vouch': 'http://localhost:9090/auth',
             'msc-gatekeeper': 'http://localhost:3003/oauth/callback', 'msc-tfa': 'http://localhost:4181/_oauth'}
SCENARIOS = {'conforming': [], 'state-forged': ['--tamper-state'], 'state-removed': ['--drop-param', 'state'],
             'code-removed': ['--drop-param', 'code']}


def sh(*cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def dex_up():
    """Dex on 127.0.0.1:5557 and the independent capture (socat -v) on 127.0.0.1:5556, the address of the issuer."""
    users = os.path.join(ROOT, '.dex-config.yaml')
    h = sh('htpasswd', '-nbBC', '10', 'x', ENV_DEX['TEST_USER_PASSWORD']).stdout.strip().split(':', 1)[1]
    clients = ''.join(f'  - id: {cid}\n    name: {cid}\n    secret: "{SECRET}"\n    redirectURIs:\n      - {uri}\n' for cid, uri in REDIRECTS.items())
    open(users, 'w').write(f"""issuer: {ISSUER}
storage:
  type: memory
web:
  http: 0.0.0.0:5556
oauth2:
  skipApprovalScreen: true
enablePasswordDB: true
staticPasswords:
  - email: "{ENV_DEX['TEST_USER']}"
    hash: "{h}"
    username: "tester"
    userID: "08a8684b-db88-4b73-90a9-3cd1661f5466"
staticClients:
{clients}""")
    os.chmod(users, 0o600)
    sh('docker', 'rm', '-f', 'msc-dex', 'msc-dexlog')
    sh('docker', 'run', '-d', '--name', 'msc-dex', '-p', '127.0.0.1:5557:5556', '-v', users + ':/etc/dex/config.yaml:ro',
       'ghcr.io/dexidp/dex:v2.41.1', 'dex', 'serve', '/etc/dex/config.yaml')
    oracle_restart()
    return wait(5556, '/dex/.well-known/openid-configuration')


def oracle_restart():
    sh('docker', 'rm', '-f', 'msc-dexlog')
    sh('docker', 'run', '-d', '--name', 'msc-dexlog', '-p', '127.0.0.1:5556:5556', 'alpine/socat:1.8.0.3', '-v',
       'TCP-LISTEN:5556,fork,reuseaddr', 'TCP:host.docker.internal:5557')
    wait(5556)


def oracle_read():
    """Token requests and the status of the response to each, from the log of the independent capture (socat -v): each
    token request is paired with the next response chunk; the Clients send one request at a time."""
    log = sh('docker', 'logs', 'msc-dexlog')
    text = log.stdout + log.stderr
    chunks = re.split(r'([<>]) \d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d+ +length=\d+ from=\d+ to=\d+\n', text)[1:]   # a chunk may follow a body without newline
    seq = list(zip(chunks[0::2], chunks[1::2]))
    statuses = []
    for i, (d, body) in enumerate(seq):
        if d == '>' and re.match(r'POST /dex/token\b', body):
            st = next((re.match(r'HTTP/1\.[01] (\d{3})', b).group(1) for d2, b in seq[i + 1:] if d2 == '<' and re.match(r'HTTP/1\.[01] \d{3}', b)), None)
            statuses.append(st)
    return dict(token_requests=len(statuses), token_statuses=statuses, tokens_issued=statuses.count('200'))


def stop_logger():
    for pat in ('eu.fbk.msclogger.StandaloneProxy',):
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
    """Port forwarder (what the Client sends to localhost:5556 goes to the Client listener of MSC Logger), then the Client."""
    stop_app()
    sh('docker', 'run', '-d', '--name', 'msc-net', '-p', f"127.0.0.1:{c['port']}:{c['cport']}", 'alpine/socat:1.8.0.3',
       'TCP-LISTEN:5556,fork,reuseaddr,bind=127.0.0.1', 'TCP:host.docker.internal:8082')
    if c.get('db'):
        sh('docker', 'run', '-d', '--name', 'msc-db', '--network', 'container:msc-net', '-e', 'POSTGRES_USER=app', '-e', 'POSTGRES_PASSWORD=' + HEX,
           '-e', 'POSTGRES_DB=app', c['db'])
        time.sleep(12)
    if c.get('upstream'):
        sh('docker', 'run', '-d', '--name', 'msc-db', '--network', 'container:msc-net', '--entrypoint', 'sh', 'alpine/socat:1.8.0.3', '-c',
           'while true; do printf "HTTP/1.0 200 OK\\r\\nContent-Type: text/plain\\r\\nContent-Length: 2\\r\\n\\r\\nok" | nc -l -p %d -s 127.0.0.1; done' % c['upstream'])
        time.sleep(2)
    envfile = os.path.join(ROOT, '.env.' + name)
    with open(envfile, 'w') as f:
        f.writelines(f'{k}={v}\n' for k, v in c['env'].items())
    cmd = ['docker', 'run', '-d', '--name', 'msc-app', '--network', 'container:msc-net', '--env-file', envfile]
    if c.get('volume'):
        cmd += ['-v', os.path.join(APPS, 'node') + ':/app', '-v', os.path.join(ROOT, 'node') + ':/app/dex', '-w', '/app']
    sh(*(cmd + [c['image']] + c.get('cmd', [])))
    ok = wait(c['port'], c['ready'])
    if ok and c.get('after'):
        a = sh(*c['after'])
        ok = a.returncode == 0
        log.write('set-up command: ' + ('ok' if ok else 'failed ' + a.stderr[-300:]) + '\n')
    log.write(f"application {'ready' if ok else 'NOT READY'}\n")
    os.remove(envfile)
    return ok


def config_dex():
    """Endpoint List and labels of Phase 1 for Dex: those of Keycloak (../msc-drawer-conformance-keycloak/config/oidc-keycloak.json)
    with the paths of Dex: authorization endpoint /dex/auth, login pages /dex/auth/local and /dex/auth/local/login, approval
    /dex/approval (which returns the authorization response with skipApprovalScreen), token endpoint /dex/token."""
    cfg = json.load(open(os.path.join(KC, 'config', 'oidc-keycloak.json')))
    cfg['sessionId'] = 'dex'
    A = '/realms/msc-study/protocol/openid-connect'
    eps = []
    for e in cfg['endpoints']:
        if e['actor'] != 'AS':
            eps.append(e); continue
        e = dict(e, host='localhost:5556')
        if e['path'] == A + '/auth':
            eps += [dict(e, path='/dex/auth'), dict(e, path='/dex/auth/local'), dict(e, path='/dex/approval', methods=['GET', 'POST'])]
        elif e['path'] == '/realms/msc-study/login-actions/authenticate':
            eps.append(dict(e, path='/dex/auth/local/login', methods=['GET', 'POST']))
        elif e['path'] == A + '/token':
            eps.append(dict(e, path='/dex/token'))
    cfg['endpoints'] = eps
    labels = []
    for l in cfg['labels']:
        p = l.get('path', '')
        if p == A + '/auth' and l['label'] == 'AuthRequest':
            labels.append(dict(l, path='/dex/auth'))
        elif l['label'] == 'AuthResponse':
            if p == A + '/auth':
                labels.append(dict(l, path='/dex/approval'))
            else:
                labels.append(dict(l, path='/dex/auth/local/login'))
        elif p == A + '/token':
            labels.append(dict(l, path='/dex/token'))
        else:
            labels.append(l)
    cfg['labels'] = labels
    return cfg


def configs(name, c, run):
    cfg = config_dex()
    cfg['webapp'] = ''; cfg['eventLog'] = f'runs/{run}/events.jsonl'
    host = f"localhost:{c['port']}"
    for e in cfg['endpoints']:
        if e['actor'] == 'Client':
            e['host'] = host; e['path'] = c['start'] if e['path'] == '/login' else c['cb']
    if c['start'] == c['cb']:
        seen, eps = set(), []
        for e in cfg['endpoints']:
            k = (e['actor'], e['path'])
            if k not in seen:
                seen.add(k); eps.append(e)
        cfg['endpoints'] = eps
    labels = []
    for l in cfg['labels']:
        if l.get('path') == '/cb':
            if c['start'] == c['cb']:
                labels += [dict(l, path=c['cb'], requiredParams=['code']), dict(l, path=c['cb'], requiredParams=['state'])]
            else:
                labels.append(dict(l, path=c['cb']))
        elif l.get('path') == '/login':
            labels.append(dict(l, path=c['start']))
        else:
            labels.append(l)
    cfg['labels'] = labels
    for p in c.get('extra_endpoints', []):
        cfg['endpoints'].append({'actor': 'Client', 'host': host, 'path': p, 'methods': ['GET']})
    json.dump(cfg, open(os.path.join(ROOT, 'runs', run, 'config.json'), 'w'), indent=1)
    model = open(MODELS[c.get('model', 'oidc')]).read().replace('http://localhost:5050/cb', f"http://{host}{c['cb']}")
    os.makedirs(os.path.join(ROOT, 'runs', '_models'), exist_ok=True)
    open(os.path.join(ROOT, 'runs', '_models', name + '.json'), 'w').write(model)


def run(name, c, run_name, opts, fresh_app):
    d = os.path.join(ROOT, 'runs', run_name)
    os.makedirs(d, exist_ok=True)
    for f in ('events.jsonl', 'oracle.json'):
        if os.path.exists(os.path.join(d, f)):
            os.remove(os.path.join(d, f))
    configs(name, c, run_name)
    stop_logger()
    proxy = subprocess.Popen([JAVA, '-cp', JAR, 'eu.fbk.msclogger.StandaloneProxy', f'runs/{run_name}/config.json'], cwd=ROOT,
                             stdout=open(os.path.join(d, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)
    wait(8081); wait(8082)
    with open(os.path.join(d, 'app.log'), 'w') as log:
        ok = start_app(name, c, log) if fresh_app else wait(c['port'], c['ready'], 20)
    oracle_restart()
    out = sh(PY, os.path.join(ROOT, 'app_flow_dex.py'), '--proxy', 'http://127.0.0.1:8081', '--start',
             f"http://localhost:{c['port']}{c.get('driver_start', c['start'])}{c.get('start_query', '')}",
             *c.get('driver', []), '--callback-path', c['cb'], *opts, cwd=ROOT)
    open(os.path.join(d, 'browser.log'), 'w').write(('' if ok else 'APPLICATION NOT READY\n') + out.stdout + out.stderr[-1500:])
    time.sleep(2)
    json.dump(oracle_read(), open(os.path.join(d, 'oracle.json'), 'w'))
    lg = sh('docker', 'logs', '--tail', '40', 'msc-app')
    open(os.path.join(d, 'app.log'), 'a').write(lg.stderr[-6000:] + lg.stdout[-6000:])
    proxy.terminate(); stop_logger()


DROP = {'T1': ['state', 'nonce'], 'T2': ['state'], 'T3': ['state'], 'T4': ['Authorization']}
CRITERION = 'missing header Authorization'


def relaxed_model(m):   # the relaxed profile of ../msc-drawer-standard-profile
    m = json.loads(json.dumps(m))
    for t in m['transitions']:
        for f in DROP.get(t['id'], []):
            t['required'] = [x for x in t['required'] if x != f]
            t.get('locations', {}).pop(f, None)
    for a in m.get('auxiliaryAfter', []):
        a['required'] = [x for x in a.get('required', []) if x != 'Authorization']
        a.get('locations', {}).pop('Authorization', None)
    return m


def check(model, logs):
    out = os.path.join(ROOT, 'work', '_report.json'); os.makedirs(os.path.dirname(out), exist_ok=True)
    subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', model] + logs + ['--json', out], check=True, stdout=subprocess.DEVNULL, cwd=ROOT)
    return {os.path.basename(os.path.dirname(x['run'])): sorted({v['code'] for v in x['violations']}) for x in json.load(open(out))}


if __name__ == '__main__':
    assert hashlib.sha256(open(JAR, 'rb').read()).hexdigest() == JAR_SHA, 'not the frozen MSC Checker'
    ONLY = sys.argv[sys.argv.index('--only') + 1].split(',') if '--only' in sys.argv else None
    if not dex_up():
        raise SystemExit('Dex not ready')
    if '--smoke' in sys.argv:   # one conforming login for each Client, to test the set-up: MSC Checker is not run
        for name, c in CLIENTS.items():
            if ONLY and name not in ONLY:
                continue
            run(name, c, 'smoke-' + name, [], True)
            d = os.path.join(ROOT, 'runs', 'smoke-' + name)
            print('==', name); print(open(os.path.join(d, 'browser.log')).read().rstrip())
            print('-- independent capture:', json.load(open(os.path.join(d, 'oracle.json'))))
            stop_app()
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
                if not (REUSE and os.path.exists(os.path.join(ROOT, 'runs', r, 'oracle.json'))):
                    run(name, c, r, opts, fresh); fresh = False
                d = os.path.join(ROOT, 'runs', r)
                blog = open(os.path.join(d, 'browser.log')).read()
                cb = [l[len('callback: '):] for l in blog.splitlines() if l.startswith('callback: ')]
                runs.append(dict(client=name, scenario=scen, run=r, oracle=json.load(open(os.path.join(d, 'oracle.json'))),
                                 callback_response=cb[0] if cb else 'no callback'))
        stop_app()
    sh('docker', 'rm', '-f', 'msc-dex', 'msc-dexlog')
    for name in sorted({r['client'] for r in runs}):
        rs = [r for r in runs if r['client'] == name]
        if not os.path.exists(os.path.join(ROOT, 'runs', '_models', name + '.json')):
            configs(name, CLIENTS[name], rs[0]['run'])
        strict_model = os.path.join(ROOT, 'runs', '_models', name + '.json')
        rel_model = os.path.join(ROOT, 'runs', '_models', name + '-relaxed.json')
        json.dump(relaxed_model(json.load(open(strict_model))), open(rel_model, 'w'), indent=1)
        rel_logs = []
        for r in rs:
            d = os.path.join(ROOT, 'work', r['run']); os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, 'events.jsonl'), 'w') as out:
                for line in open(os.path.join(ROOT, 'runs', r['run'], 'events.jsonl')):
                    e = json.loads(line)
                    if e.get('label') == 'TokenRequest' and CRITERION in (e.get('anomalies') or []):
                        e['anomalies'] = [a for a in e['anomalies'] if a != CRITERION]; e['anomalous'] = bool(e['anomalies'])
                    out.write(json.dumps(e) + '\n')
            rel_logs.append(os.path.join(d, 'events.jsonl'))
        strict = check(strict_model, [os.path.join(ROOT, 'runs', r['run'], 'events.jsonl') for r in rs])
        rel = check(rel_model, rel_logs)
        for r in rs:
            r['strict'], r['relaxed'] = strict[r['run']], rel[r['run']]
    json.dump(runs, open(os.path.join(HERE, 'dex-report.json'), 'w'), indent=1)
    print(len(runs), 'runs; scored by score.py')
