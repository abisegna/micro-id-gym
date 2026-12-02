"""Registers the SAML Service Providers of the evaluation in the realm msc-study of the running Keycloak 26.

Clients (SAML 2.0, Response over HTTP-POST, AuthnRequests not signed):
  msc-sp           valid redirect URI http://localhost:5060/acs; Response (document) signed by the IdP
  msc-sp-lax       valid redirect URI * (any AssertionConsumerServiceURL is accepted)
  msc-sp-unsigned  as msc-sp, but the IdP signs neither the Response nor the Assertion
Uses the admin credentials of ../msc-drawer-conformance-keycloak/.env (test-only values, never printed).
"""
import json, os, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ENV = dict(l.strip().split('=', 1) for l in open(os.path.join(HERE, '..', 'msc-drawer-conformance-keycloak', '.env'))
           if '=' in l and not l.startswith('#'))
KC = os.environ.get('KC_URL', 'http://localhost:8080')
REALM = 'msc-study'
ACS = 'http://localhost:5060/acs'


def call(method, path, token=None, body=None, form=None):
    data = urllib.parse.urlencode(form).encode() if form else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(KC + path, data=data, method=method)
    if token:
        req.add_header('Authorization', 'Bearer ' + token)
    if body is not None:
        req.add_header('Content-Type', 'application/json')
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            raw = r.read()
            return r.status, json.loads(raw) if raw and raw[:1] in (b'{', b'[') else None
    except urllib.error.HTTPError as e:
        return e.code, None


status, tok = call('POST', '/realms/master/protocol/openid-connect/token',
                   form={'grant_type': 'password', 'client_id': 'admin-cli',
                         'username': ENV['KC_ADMIN'], 'password': ENV['KC_ADMIN_PASSWORD']})
assert status == 200, f'admin login failed: HTTP {status}'
token = tok['access_token']


def client(client_id, redirect_uris, signed=True):
    return {'clientId': client_id, 'protocol': 'saml', 'enabled': True, 'redirectUris': redirect_uris,
            'frontchannelLogout': False,
            'attributes': {'saml.client.signature': 'false', 'saml.server.signature': 'true' if signed else 'false',
                           'saml.assertion.signature': 'false', 'saml.force.post.binding': 'true',
                           'saml_force_name_id_format': 'false', 'saml_name_id_format': 'username',
                           'saml_assertion_consumer_url_post': ''}}


for c in (client('msc-sp', [ACS]), client('msc-sp-lax', ['*']), client('msc-sp-unsigned', [ACS], signed=False)):
    _, found = call('GET', f'/admin/realms/{REALM}/clients?clientId={c["clientId"]}', token)
    if found:
        st, _ = call('PUT', f'/admin/realms/{REALM}/clients/{found[0]["id"]}', token, c)
    else:
        st, _ = call('POST', f'/admin/realms/{REALM}/clients', token, c)
    print(f'{c["clientId"]}: HTTP {st}')
