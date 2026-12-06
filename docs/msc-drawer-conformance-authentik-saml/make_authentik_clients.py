"""Registers, in the realm msc-study of the running Keycloak 26, the two SAML clients of the authentik experiment:
  sp-a (authentik's SAML Source): entityID http://localhost:9100/source/saml/kc/metadata/, ACS .../acs/, Response signed
  sp-b (foreign SP): a second SP whose signed assertion the confusion scenario delivers to authentik
Keycloak signs the Response with the realm key (which authentik verifies). Admin creds from the Keycloak .env; never printed.
"""
import json, os, urllib.parse, urllib.request, urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
ENV = dict(l.strip().split('=', 1) for l in open(os.path.join(HERE, '..', 'msc-drawer-conformance-keycloak', '.env'))
           if '=' in l and not l.startswith('#'))
KC = os.environ.get('KC_URL', 'http://localhost:8080')
AK = os.environ.get('AK_URL', 'http://localhost:9100')
REALM = 'msc-study'
AK_ACS = AK + '/source/saml/kc/acs/'
AK_ENTITY = AK + '/source/saml/kc/metadata/'
SPB_ACS = 'http://localhost:6060/acs'
SPB_ENTITY = 'sp-b-foreign'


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


def mapper(name, user_attr, saml_attr):
    return {'name': name, 'protocol': 'saml', 'protocolMapper': 'saml-user-property-mapper',
            'config': {'user.attribute': user_attr, 'attribute.name': saml_attr,
                       'attribute.nameformat': 'Basic', 'friendly.name': saml_attr}}


def saml_client(client_id, acs):
    return {'clientId': client_id, 'protocol': 'saml', 'enabled': True, 'redirectUris': [acs],
            'frontchannelLogout': False,
            'attributes': {'saml.client.signature': 'false', 'saml.server.signature': 'true',
                           'saml.assertion.signature': 'false', 'saml.force.post.binding': 'true',
                           'saml_force_name_id_format': 'true', 'saml_name_id_format': 'username',
                           'saml_assertion_consumer_url_post': acs, 'saml.authnstatement': 'true'},
            'protocolMappers': [mapper('username', 'username', 'username'),
                                mapper('email', 'email', 'email'),
                                mapper('name', 'username', 'name')]}


for c in (saml_client(AK_ENTITY, AK_ACS), saml_client(SPB_ENTITY, SPB_ACS)):
    _, found = call('GET', f'/admin/realms/{REALM}/clients?clientId={urllib.parse.quote(c["clientId"], safe="")}', token)
    if found:
        st, _ = call('PUT', f'/admin/realms/{REALM}/clients/{found[0]["id"]}', token, c)
    else:
        st, _ = call('POST', f'/admin/realms/{REALM}/clients', token, c)
    print(f'{c["clientId"]}: HTTP {st}')
