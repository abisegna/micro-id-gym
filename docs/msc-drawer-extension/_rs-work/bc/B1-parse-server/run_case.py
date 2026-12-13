"""B1, GHSA-48mh-j4p5-7j9v (CVE-2026-30949): parse-server Keycloak adapter, azp not validated. 8.6.17 / 8.6.18.
Conforming: an access token that Keycloak issued to parse-app (the client-id of the adapter) for alice, in authData.
Attack (the advisory's): an access token of the same realm and user issued to another client (other-app).
Usage: python3 run_case.py <scratch dir>   (npm trees in <scratch>/ps/a and /ps/f, Keycloak up: kc_setup.py)"""
import base64, json, os, secrets, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from common import *
S = sys.argv[1]
CASE = os.path.dirname(os.path.abspath(__file__))
PW = json.load(open(S + '/kc/pw.json'))
KC = 'https://localhost:12300/realms/bc/protocol/openid-connect'
RS, PROXY = 12310, 12321
RELEASES = {'8.6.17': ('a', 'msc-bc-kc'), '8.6.18': ('f', 'https://msc-bc-kc')}   # auth-server-url: see CASE.md
model = json.load(open(os.path.join(CFG, 'reference-token-presentation.json')))
model['presentation'].update({'to': 'Client', 'authorizedParties': ['parse-app']})
for c in model['constraints']:
    if c['id'] == 'R1': c['values'] = ['parse-api']
    if c['id'] == 'R2': c['values'] = ['https://msc-bc-kc/realms/bc']
json.dump(model, open(os.path.join(CASE, 'model.json'), 'w'), indent=1)
jwks = http('GET', KC + '/certs')[1]


def token(client):
    st, body, _ = http('POST', KC + '/token', form({'grant_type': 'password', 'client_id': client, 'username': 'alice',
                                                    'password': PW['alice'], 'scope': 'openid'}),
                       {'Content-Type': 'application/x-www-form-urlencoded'})
    t = json.loads(body)['access_token']
    claims = json.loads(base64.urlsafe_b64decode(t.split('.')[1] + '=='))
    return t, claims


for rel, (d, kc_url) in RELEASES.items():
    sh('docker', 'rm', '-f', 'msc-bc-mongo', 'msc-bc-parse')
    sh('docker', 'run', '-d', '--name', 'msc-bc-mongo', '--network', 'msc-bc-net', 'mongo:6.0.13')
    r = sh('docker', 'run', '-d', '--name', 'msc-bc-parse', '--network', 'msc-bc-net', '-p', '127.0.0.1:%d:1337' % RS,
           '-v', S + '/ps/' + d + ':/w:ro', '-v', CASE + '/app:/app:ro', '-v', S + '/kc/cert.pem:/ca.pem:ro',
           '-e', 'NODE_EXTRA_CA_CERTS=/ca.pem', '-e', 'NODE_PATH=/w/node_modules', '-e', 'DB_URI=mongodb://msc-bc-mongo:27017/ps',
           '-e', 'MASTER_KEY=' + secrets.token_urlsafe(16), '-e', 'KC_URL=' + kc_url, 'node:24-bookworm', 'node', '/app/server.js')
    for i in range(60):
        time.sleep(2)
        if 'parse-server ready' in sh('docker', 'logs', 'msc-bc-parse').stdout: break
    else:
        print(rel, 'parse-server did not start', sh('docker', 'logs', '--tail', '20', 'msc-bc-parse').stderr[-800:]); sys.exit(1)
    time.sleep(2)
    for sc in ('conforming', 'attack'):
        for n in range(1, 6):
            run = os.path.join(CASE, 'runs', '%s-%s-%d' % (rel, sc, n))
            os.makedirs(run, exist_ok=True)
            open(os.path.join(run, 'jwks.json'), 'w').write(jwks)
            cfg = {'listeners': {str(PROXY): 'User-Agent'}, 'endpoints': [{'actor': 'Client', 'host': 'localhost:%d' % RS, 'path': '*'}],
                   'eventLog': 'events.jsonl', 'protocol': 'OIDC', 'sessionId': 'bc', 'webapp': '', 'defaultSource': 'User-Agent',
                   'labels': [], 'metadata': ['error'],
                   'presentedTokens': {'json': ['authData.keycloak.access_token'], 'actors': ['Client'], 'jwks': ['jwks.json']}}
            p = proxy_start(run, cfg, PROXY)
            t, cl = token('parse-app' if sc == 'conforming' else 'other-app')
            body = json.dumps({'authData': {'keycloak': {'access_token': t, 'id': cl['sub'], 'roles': cl.get('roles'), 'groups': cl.get('groups')}}})
            st, resp, _ = http('POST', 'http://localhost:%d/parse/users' % RS, body,
                               {'Content-Type': 'application/json', 'X-Parse-Application-Id': 'app'}, proxy=PROXY)
            proxy_stop(p)
            try: rj = json.loads(resp)
            except ValueError: rj = {}
            open(os.path.join(run, 'driver.log'), 'w').write(json.dumps({
                'release': rel, 'scenario': sc, 'token_azp': cl.get('azp'), 'token_aud': cl.get('aud'), 'status': st,
                'session_issued': 'sessionToken' in rj, 'error': rj.get('error'), 'code': rj.get('code')}) + '\n')
            rep = check(os.path.join(CASE, 'model.json'), run)
            print(rel, sc, n, 'HTTP', st, 'session' if 'sessionToken' in rj else rj.get('error'), codes(rep), flush=True)
    sh('docker', 'rm', '-f', 'msc-bc-mongo', 'msc-bc-parse')
print(*tabulate(CASE, list(RELEASES), 'R6')[1], sep='\n')
