"""Vouch Proxy and Gatekeeper run again with a longer Endpoint List: the harness of
../msc-drawer-prospective/evaluation/prospective_eval.py, with the two changes marked CHANGE below; see README.md.

Usage: python3 endpoint_list_eval.py [--reuse] [--smoke] [--only CLIENT,...]
"""
import base64, json, os, socket, subprocess, sys, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = HERE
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
    'vouch-proxy': dict(kind='application', image='quay.io/vouch/vouch-proxy:0.51.0', client_id='msc-vouch', port=9090, cport=9090,
                        start='/login', start_query='?url=http://localhost:9090/validate', cb='/auth', ready='/healthcheck',
                        extra_endpoints=['/auth/*'],     # CHANGE: the pages of Vouch Proxy that follow the callback
                        env={
        'VOUCH_PORT': '9090', 'VOUCH_LISTEN': '0.0.0.0', 'VOUCH_ALLOWALLUSERS': 'true', 'VOUCH_COOKIE_SECURE': 'false',
        'VOUCH_COOKIE_DOMAIN': 'localhost', 'VOUCH_JWT_SECRET': HEX + HEX, 'OAUTH_PROVIDER': 'oidc', 'OAUTH_CLIENT_ID': 'msc-vouch',
        'OAUTH_CLIENT_SECRET': SECRET, 'OAUTH_AUTH_URL': OIDC + '/auth', 'OAUTH_TOKEN_URL': OIDC + '/token',
        'OAUTH_USER_INFO_URL': OIDC + '/userinfo', 'OAUTH_CALLBACK_URL': 'http://localhost:9090/auth',
        'OAUTH_SCOPES': 'openid,email,profile'}),
    'gatekeeper': dict(kind='application', image='quay.io/gogatekeeper/gatekeeper:5.1.0', client_id='msc-gatekeeper', port=3003, cport=3000,
                       start='/oauth/authorize', driver_start='/', cb='/oauth/callback', ready='/oauth/health',
                       extra_endpoints=['/'],           # CHANGE: the protected page of Gatekeeper that starts the login
                       upstream=9000,                   # CHANGE: an upstream that answers; the first set-up had none (500 after the login)
                       env={'PROXY_CLIENT_SECRET': SECRET, 'PROXY_ENCRYPTION_KEY': HEX},
                       cmd=['--discovery-url=' + ISSUER, '--client-id=msc-gatekeeper', '--listen=0.0.0.0:3000',
                            '--redirection-url=http://localhost:3003', '--upstream-url=http://127.0.0.1:9000', '--secure-cookie=false', '--enable-default-deny=true', '--enable-default-deny-strict=false', '--verbose=true']),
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
    if c.get('upstream'):            # CHANGE: the application behind Gatekeeper, a fixed page, in the same network namespace
        sh('docker', 'run', '-d', '--name', 'msc-db', '--network', 'container:msc-net', '--entrypoint', 'sh', 'alpine/socat:1.8.0.3', '-c',
           'while true; do printf "HTTP/1.0 200 OK\\r\\nContent-Type: text/plain\\r\\nContent-Length: 2\\r\\n\\r\\nok" | nc -l -p %d -s 127.0.0.1; done' % c['upstream'])
        time.sleep(2)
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
    for p in c.get('extra_endpoints', []):       # CHANGE: the longer Endpoint List
        cfg['endpoints'].append({'actor': 'Client', 'host': host, 'path': p, 'methods': ['GET']})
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


# CHANGE: each run is checked with the strict profile and with the standard profile of standard_profile_eval.py
sys.argv = sys.argv[:1]
DROP = {'T1': ['state', 'nonce'], 'T2': ['state'], 'T3': ['state'], 'T4': ['Authorization']}
CRITERION = 'missing header Authorization'
def standard_model(m):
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
EXPECTED = {   # E3, standard profile; fixed before the runs
 ('gatekeeper', 'conforming'): [], ('vouch-proxy', 'conforming'): [],
 ('gatekeeper', 'state-forged'): ['constraint:C3', 'constraint:C6', 'constraint:C7', 'field:T4.redirect_uri', 'missing:T5', 'unexpected:Error', 'unexpected:duplicate:TokenRequest'],
 ('gatekeeper', 'state-removed'): ['constraint:C3', 'constraint:C6', 'constraint:C7', 'field:T4.redirect_uri', 'missing:T5', 'unexpected:Error', 'unexpected:duplicate:TokenRequest'],
 ('gatekeeper', 'code-removed'): ['constraint:C4', 'field:T3.code', 'malformed:T3', 'missing:T4', 'missing:T5', 'unexpected:Error'],
 ('vouch-proxy', 'state-forged'): ['constraint:C3', 'missing:T4', 'missing:T5', 'unexpected:Error'],
 ('vouch-proxy', 'state-removed'): ['constraint:C3', 'missing:T4', 'missing:T5', 'unexpected:Error'],
 ('vouch-proxy', 'code-removed'): ['constraint:C4', 'field:T3.code', 'malformed:T3', 'missing:T5', 'unexpected:Error'],
}
for name in sorted({r['client'] for r in runs}):
    rs = [r for r in runs if r['client'] == name]
    strict_model = os.path.join(ROOT, 'runs', '_models', name + '.json')
    std_model = os.path.join(ROOT, 'runs', '_models', name + '-standard.json')
    json.dump(standard_model(json.load(open(strict_model))), open(std_model, 'w'), indent=1)
    std_logs = []
    for r in rs:
        d = os.path.join(ROOT, 'work', r['run']); os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, 'events.jsonl'), 'w') as out:
            for line in open(os.path.join(ROOT, 'runs', r['run'], 'events.jsonl')):
                e = json.loads(line)
                if e.get('label') == 'TokenRequest' and CRITERION in (e.get('anomalies') or []):
                    e['anomalies'] = [a for a in e['anomalies'] if a != CRITERION]; e['anomalous'] = bool(e['anomalies'])
                out.write(json.dumps(e) + '\n')
        std_logs.append(os.path.join(d, 'events.jsonl'))
    strict = check(strict_model, [os.path.join(ROOT, 'runs', r['run'], 'events.jsonl') for r in rs]); std = check(std_model, std_logs)
    for r in rs:
        r['strict'], r['standard'] = strict[r['run']], std[r['run']]
        r['expected'] = sorted(EXPECTED[(r['client'], r['scenario'])])
conf = [r for r in runs if r['scenario'] == 'conforming']
FAULT = ('state-forged', 'state-removed')
summary = {'runs': len(runs), 'E1': sum(not r['standard'] for r in conf), 'E2': sum(r['strict'] == ['field:T1.nonce'] for r in conf), 'conforming': len(conf),
           'E3': sum(r['standard'] == r['expected'] for r in runs),
           'E4_C7': sum(('constraint:C7' in r['standard']) == (r['scenario'] in FAULT and bool(r['idp_events'])) for r in runs),
           'E4_T4': sum(('missing:T4' in r['standard']) == (not r['idp_events']) for r in runs)}
json.dump(dict(summary=summary, runs=runs), open(os.path.join(HERE, 'endpoint-list-report.json'), 'w'), indent=1)
L = ['# Vouch Proxy and Gatekeeper with a longer Endpoint List', '', f"{len(runs)} new runs on Keycloak 26.4.0.", '',
     '| Client | Scenario | Runs | IdP log | Strict profile | Standard profile |', '|---|---|---|---|---|---|']
seen = {}
for r in runs:
    seen.setdefault((r['client'], r['scenario'], ', '.join(r['idp_events']) or 'none', ', '.join(r['strict']) or 'none', ', '.join(r['standard']) or 'none'), []).append(1)
for k, v in seen.items():
    L.append('| ' + ' | '.join([k[0], k[1], str(len(v)), k[2], k[3], k[4]]) + ' |')
L += ['', '| Prediction | Runs in agreement |', '|---|---|',
      f"| E1: no deviation in a conforming login, standard profile | {summary['E1']}/{summary['conforming']} |",
      f"| E2: only the missing nonce in a conforming login, strict profile | {summary['E2']}/{summary['conforming']} |",
      f"| E3: report with the standard profile as predicted | {summary['E3']}/{summary['runs']} |",
      f"| E4: C7 iff a token request follows a forged or removed state (IdP log) | {summary['E4_C7']}/{summary['runs']} |",
      f"| E4: T4 missing iff the IdP log shows no code-to-token event | {summary['E4_T4']}/{summary['runs']} |"]
open(os.path.join(HERE, 'endpoint-list-results.md'), 'w').write('\n'.join(L) + '\n'); print('\n'.join(L))
