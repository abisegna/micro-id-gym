"""Creates, in the Keycloak of the OSBT lab (its own container, port 9998 in the lab's network namespace), the realm of
one OSBT case: one confidential Client and two users (the victim and the attacker of the OSBT scenarios). Run inside the
lab container. Environment: KC (base URL), KC_ADMIN, KC_ADMIN_PASSWORD, REALM, CLIENT_ID, CLIENT_SECRET,
REDIRECT_URIS (comma separated), WEB_ORIGIN, USERS (user=password,user=password). Idempotent (409 = present)."""
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

KC = os.environ.get('KC', 'http://localhost:9998')
REALM = os.environ['REALM']


def call(method, path, body=None, token=None, form=False):
    data = None
    if body is not None:
        data = urllib.parse.urlencode(body).encode() if form else json.dumps(body).encode()
    req = urllib.request.Request(KC + path, data=data, method=method)
    req.add_header('Content-Type', 'application/x-www-form-urlencoded' if form else 'application/json')
    if token:
        req.add_header('Authorization', 'Bearer ' + token)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        return e.code, e.read()[:300]


for _ in range(180):
    try:
        urllib.request.urlopen(KC + '/realms/master', timeout=5)
        break
    except Exception:
        time.sleep(1)
else:
    raise SystemExit('Keycloak did not start')

_, tok = call('POST', '/realms/master/protocol/openid-connect/token',
              {'grant_type': 'password', 'client_id': 'admin-cli', 'username': os.environ['KC_ADMIN'],
               'password': os.environ['KC_ADMIN_PASSWORD']}, form=True)
token = tok['access_token']

st, _ = call('POST', '/admin/realms', {'realm': REALM, 'enabled': True, 'sslRequired': 'none',
                                        'registrationAllowed': False, 'loginWithEmailAllowed': True}, token)
print('realm', REALM, st)
origin = os.environ['WEB_ORIGIN']
client = {'clientId': os.environ['CLIENT_ID'], 'name': os.environ['CLIENT_ID'], 'enabled': True,
          'protocol': 'openid-connect', 'standardFlowEnabled': True, 'implicitFlowEnabled': False,
          'directAccessGrantsEnabled': False, 'serviceAccountsEnabled': False, 'publicClient': False,
          'secret': os.environ['CLIENT_SECRET'], 'redirectUris': os.environ['REDIRECT_URIS'].split(','),
          'webOrigins': [origin], 'rootUrl': origin}
st, _ = call('POST', f'/admin/realms/{REALM}/clients', client, token)
print('client', os.environ['CLIENT_ID'], st)

for pair in os.environ['USERS'].split(','):
    user, password = pair.split('=', 1)
    body = {'username': user, 'enabled': True, 'emailVerified': True, 'email': user if '@' in user else user + '@example.org',
            'firstName': 'Test', 'lastName': user.split('@')[0],
            'credentials': [{'type': 'password', 'value': password, 'temporary': False}]}
    st, _ = call('POST', f'/admin/realms/{REALM}/users', body, token)
    print('user', user, st)
