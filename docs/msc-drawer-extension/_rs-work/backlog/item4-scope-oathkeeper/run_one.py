"""Ory Oathkeeper CVE-2021-32701 (GHSA-vfvf-6gx5-mqv6 / GHSA-qvp4-rpmr-xwrr), v0.38.11-beta.1 (affected) vs
v0.38.12-beta.1 (fixed): the oauth2_introspection cache answers for a rule whose required scope the token lacks.

Usage: run_one.py <scratch dir> <logger jar> <affected|fixed> <conforming|attack> <n>
  <scratch dir> holds client.json (the secret of the client oath-rs of our Keycloak realm, outside the repository).
Setup (as in _rs-work/go2/oathkeeper-cve-2021-32701/case.py): decisions API with two rules, /foo requires scope foo,
/bar requires scope bar; oauth2_introspection with the cache enabled, scope_strategy exact, introspection at our
Keycloak (127.0.0.1:11300, realm msc-rs-backlog), reached from the container as host.docker.internal:11300; the
token is asked with that Host so that its iss is the URL at which it is introspected.
  conforming : token with scope "foo bar"; GET /decisions/foo, then GET /decisions/bar.
  attack     : token with scope "foo" only; GET /decisions/foo (valid, cached), then GET /decisions/bar.
A new Oathkeeper container (empty cache) and a new Logger per run. Ports: Oathkeeper 11382, Logger listener 11390.
"""
import base64, json, os, socket, subprocess, sys, time, urllib.error, urllib.parse, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__))
S, JAR, release, scenario, n = sys.argv[1:6]
IMAGES = {'affected': 'oryd/oathkeeper:v0.38.11-beta.1', 'fixed': 'oryd/oathkeeper:v0.38.12-beta.1'}
NAME, PORT, LPORT = 'msc-rs-backlog-oath', 11382, 11390
KC_HOST = 'host.docker.internal:11300'
REALM = 'msc-rs-backlog'
SECRET = json.load(open(os.path.join(S, 'client.json')))['oath-rs']


def up(port):
    try:
        socket.create_connection(('127.0.0.1', port), timeout=1).close(); return True
    except OSError:
        return False


def http(method, url, headers=None, body=None, proxy=None):
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({'http': proxy} if proxy else {}))
    try:
        with opener.open(req, timeout=20) as r:
            return r.status, r.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode('utf-8', 'replace')


def token(scope):
    form = urllib.parse.urlencode({'grant_type': 'client_credentials', 'client_id': 'oath-rs', 'client_secret': SECRET, 'scope': scope}).encode()
    s, b = http('POST', f'http://127.0.0.1:11300/realms/{REALM}/protocol/openid-connect/token',
                {'Host': KC_HOST, 'Content-Type': 'application/x-www-form-urlencoded'}, form)
    assert s == 200, f'token request: {s}'
    return json.loads(b)['access_token']


name = f'{release}-{scenario}-{n}'
out = os.path.join(HERE, 'runs', name)
os.makedirs(out)
basic = base64.b64encode(f'oath-rs:{SECRET}'.encode()).decode()
d = os.path.join(S, 'conf'); os.makedirs(d, exist_ok=True)
open(os.path.join(d, 'config.yaml'), 'w').write(f'''serve:
  api:
    port: 4456
  proxy:
    port: 4455
access_rules:
  repositories:
    - file:///etc/oathkeeper/rules.json
errors:
  fallback:
    - json
authenticators:
  oauth2_introspection:
    enabled: true
    config:
      introspection_url: http://{KC_HOST}/realms/{REALM}/protocol/openid-connect/token/introspect
      scope_strategy: exact
      introspection_request_headers:
        Authorization: Basic {basic}
      cache:
        enabled: true
        ttl: 120s
authorizers:
  allow:
    enabled: true
mutators:
  noop:
    enabled: true
''')
json.dump([{'id': r, 'match': {'url': f'http://localhost:{PORT}/{r}', 'methods': ['GET']},
            'authenticators': [{'handler': 'oauth2_introspection', 'config': {'required_scope': [r]}}],
            'authorizer': {'handler': 'allow'}, 'mutators': [{'handler': 'noop'}]} for r in ('foo', 'bar')],
          open(os.path.join(d, 'rules.json'), 'w'))
cfg = {'protocol': 'OIDC', 'sessionId': 'backlog-item4-oathkeeper-' + name, 'webapp': '', 'eventLog': 'events.jsonl',
       'keepAnomalous': True, 'defaultSource': 'Client', 'listeners': {str(LPORT): 'Client'},
       'endpoints': [{'actor': 'RS', 'host': f'localhost:{PORT}', 'path': '/decisions/foo', 'methods': ['GET']},
                     {'actor': 'RS', 'host': f'localhost:{PORT}', 'path': '/decisions/bar', 'methods': ['GET']}],
       'labels': [{'label': 'TokenPresentation', 'generic': 'Request', 'path': '/decisions/foo'},
                  {'label': 'TokenPresentationResponse', 'generic': 'Response', 'path': '/decisions/foo'},
                  {'label': 'TokenPresentation', 'generic': 'Request', 'path': '/decisions/bar'},
                  {'label': 'TokenPresentationResponse', 'generic': 'Response', 'path': '/decisions/bar'}],
       'metadata': ['Authorization', 'error', 'error_description', 'WWW-Authenticate'],
       'presentedTokens': {'bearer': True, 'actors': ['RS'],
                           'jwks': [f'http://localhost:11300/realms/{REALM}/protocol/openid-connect/certs']}}
json.dump(cfg, open(os.path.join(out, 'config.json'), 'w'), indent=1)
steps, tok, proxy = [], None, None
subprocess.run(['docker', 'rm', '-f', NAME], capture_output=True)
try:
    r = subprocess.run(['docker', 'run', '-d', '--name', NAME, '-p', f'127.0.0.1:{PORT}:4456',
                        '-v', d + '/config.yaml:/etc/oathkeeper/config.yaml:ro', '-v', d + '/rules.json:/etc/oathkeeper/rules.json:ro',
                        IMAGES[release], '--config', '/etc/oathkeeper/config.yaml', 'serve'], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-300:]
    for _ in range(120):
        try:
            if http('GET', f'http://127.0.0.1:{PORT}/health/ready')[0] == 200: break
        except Exception:
            pass
        time.sleep(0.5)
    else:
        raise RuntimeError('Oathkeeper not ready')
    scope = 'foo' if scenario == 'attack' else 'foo bar'
    tok = token(scope)
    assert not up(LPORT), 'Logger port in use'
    proxy = subprocess.Popen(['java', '-cp', JAR, 'eu.fbk.msclogger.StandaloneProxy', 'config.json'], cwd=out,
                             stdout=open(os.path.join(S, f'proxy-{name}.log'), 'w'), stderr=subprocess.STDOUT)
    for _ in range(40):
        if up(LPORT): break
        time.sleep(0.25)
    time.sleep(0.5)
    for path in ('foo', 'bar'):
        st, _ = http('GET', f'http://localhost:{PORT}/decisions/{path}', {'Authorization': 'Bearer ' + tok}, proxy=f'http://127.0.0.1:{LPORT}')
        steps.append([f'GET /decisions/{path} with scope "{scope}"', st])
    time.sleep(1)
finally:
    if proxy:
        proxy.terminate(); proxy.wait()
    subprocess.run(['docker', 'rm', '-f', NAME], capture_output=True)
cap = open(os.path.join(out, 'events.jsonl')).read()
assert tok not in cap and SECRET not in cap and basic not in cap, 'a token or secret is in the capture'
json.dump({'mode': scenario, 'image': IMAGES[release], 'steps': steps}, open(os.path.join(out, 'driver-summary.json'), 'w'))
rep = os.path.join(out, 'checker-report.json')
subprocess.run(['java', '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', os.path.join(HERE, 'model.json'), os.path.join(out, 'events.jsonl'), '--json', rep], stdout=subprocess.DEVNULL)
j = json.load(open(rep))
for x in j:
    for k, v in list(x.items()):
        if isinstance(v, str) and v.startswith('/'): x[k] = os.path.basename(os.path.dirname(v)) + '/' + os.path.basename(v)
json.dump(j, open(rep, 'w'), indent=1)
print(name, steps, sorted({v['code'] for v in j[0]['violations']}), flush=True)
