"""B2, GHSA-3jp2-3mrg-2vxc (CVE-2026-49272): oauthlib device grant, device_code not validated. 4.0.0 / 4.0.1.
Conforming: device authorization, approval by the user, token request with the issued device_code.
Attack (the advisory's PoC): a token request of the public device client with an invented device_code.
Usage: python3 run_case.py <scratch dir>   (pip trees in <scratch>/ol/a and /ol/f)"""
import json, os, secrets, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from common import *
S = sys.argv[1]
CASE = os.path.dirname(os.path.abspath(__file__))
AS, PROXY = 12311, 12322
BASE = 'http://localhost:%d' % AS
GRANT = 'urn:ietf:params:oauth:grant-type:device_code'
MODEL = os.path.join(CFG, 'reference-oauth-device-grant.json')
FORM = {'Content-Type': 'application/x-www-form-urlencoded'}
CONFIG = {'protocol': 'OAuth', 'sessionId': 'bc-oauthlib', 'webapp': '', 'eventLog': 'events.jsonl', 'keepAnomalous': True,
          'defaultSource': 'Client', 'listeners': {str(PROXY): 'Client'},
          'endpoints': [{'actor': 'AS', 'host': 'localhost:%d' % AS, 'path': '/*'}],
          'labels': [{'label': 'DeviceAuthorizationRequest', 'generic': 'Request', 'path': '/device_authorization', 'requiredParams': ['client_id']},
                     {'label': 'DeviceAuthorizationResponse', 'generic': 'Response', 'path': '/device_authorization', 'requiredParams': ['device_code']},
                     {'label': 'TokenRequest', 'generic': 'Request', 'path': '/token', 'mandatoryParams': ['grant_type']},
                     {'label': 'TokenResponse', 'generic': 'Response', 'path': '/token', 'requiredParams': ['access_token']}],
          'metadata': ['client_id', 'authenticated_client', 'grant_type', 'device_code', 'user_code', 'access_token', 'token_type', 'error', 'error_description'],
          'redact': ['code', 'access_token', 'id_token', 'refresh_token', 'client_secret', 'client_assertion', 'password', 'device_code', 'user_code']}

for rel, d in (('4.0.0', 'a'), ('4.0.1', 'f')):
    sh('docker', 'rm', '-f', 'msc-bc-oauthlib')
    sh('docker', 'run', '-d', '--name', 'msc-bc-oauthlib', '-p', '127.0.0.1:%d:%d' % (AS, AS), '-v', S + '/ol/' + d + ':/olib:ro',
       '-v', CASE + '/app:/app:ro', '-e', 'PYTHONPATH=/olib', '-e', 'PYTHONDONTWRITEBYTECODE=1', 'python:3.12-slim', 'python', '/app/server.py')
    for i in range(40):
        time.sleep(0.5)
        try:
            ver = json.loads(http('GET', BASE + '/version')[1])['oauthlib']
            break
        except Exception:
            ver = None
    assert ver == rel, (ver, sh('docker', 'logs', 'msc-bc-oauthlib').stderr[-500:])
    for sc in ('conforming', 'attack'):
        for n in range(1, 6):
            run = os.path.join(CASE, 'runs', '%s-%s-%d' % (rel, sc, n))
            p = proxy_start(run, CONFIG, PROXY)
            log = {'release': rel, 'oauthlib': ver, 'scenario': sc}
            if sc == 'conforming':
                st, body, _ = http('POST', BASE + '/device_authorization', form({'client_id': 'device-client', 'scope': 'profile'}), FORM, proxy=PROXY)
                da = json.loads(body)
                log['device_authorization'] = st
                log['approve'] = http('GET', BASE + '/approve?user_code=' + da['user_code'])[0]     # the user, outside the capture
                code = da['device_code']
            else:
                code = secrets.token_urlsafe(24)                                                    # invented, never issued
            st, body, _ = http('POST', BASE + '/token', form({'grant_type': GRANT, 'device_code': code, 'client_id': 'device-client'}), FORM, proxy=PROXY)
            proxy_stop(p)
            tj = json.loads(body) if body.startswith('{') else {}
            log.update({'token_status': st, 'token_issued': 'access_token' in tj, 'error': tj.get('error')})
            open(os.path.join(run, 'driver.log'), 'w').write(json.dumps(log) + '\n')
            rep = check(MODEL, run)
            print(rel, sc, n, 'token', st, 'issued' if 'access_token' in tj else tj.get('error'), codes(rep), flush=True)
    sh('docker', 'rm', '-f', 'msc-bc-oauthlib')
print(*tabulate(CASE, ['4.0.0', '4.0.1'], 'D2')[1], sep='\n')
