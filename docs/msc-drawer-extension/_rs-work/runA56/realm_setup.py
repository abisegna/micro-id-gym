"""Create/delete the throw-away Keycloak realm msc-rs-runa56 on the shared Keycloak (127.0.0.1:8080).
One test user and one SAML client per SP under test (Response+Assertion signed, force-POST, NameID=username).
Credentials are written ONLY to $RS_SC/runa56-creds.env (scratchpad), never into the repo.
Usage: python3 realm_setup.py [create|delete]   (RS_SC must point at a scratchpad dir)"""
import os, sys, urllib.request, re, base64, hashlib
HERE = os.path.dirname(os.path.abspath(__file__))
APPS = os.path.normpath(os.path.join(HERE, '..', '..', '..', 'msc-drawer-conformance-apps'))
sys.path.insert(0, APPS)
import setup_realm as S
REALM = 'msc-rs-runa56'
CLIENTS = {
    'msc-rs-runa56-pysaml2': 'http://localhost:11764/acs',
    'msc-rs-runa56-nodesaml': 'http://localhost:11772/acs',
    'msc-rs-runa56-passportsaml': 'http://localhost:11776/acs',
    'msc-rs-runa56-socialcore': 'http://localhost:11784/complete/saml/',
}
action = sys.argv[1] if len(sys.argv) > 1 else 'create'
tok = S.admin()
if action == 'delete':
    st, _ = S.call('DELETE', f'/admin/realms/{REALM}', token=tok); print('delete realm', st); sys.exit()
st, _ = S.call('POST', '/admin/realms', {'realm': REALM, 'enabled': True}, tok); print('create realm', st)
for cid, acs in CLIENTS.items():
    c = {'clientId': cid, 'protocol': 'saml', 'enabled': True, 'redirectUris': [acs], 'frontchannelLogout': False,
         'attributes': {'saml.client.signature': 'false', 'saml.server.signature': 'true', 'saml.assertion.signature': 'true',
                        'saml.force.post.binding': 'true', 'saml_force_name_id_format': 'false',
                        'saml_name_id_format': 'username', 'saml_assertion_consumer_url_post': acs}}
    _, found = S.call('GET', f'/admin/realms/{REALM}/clients?clientId={cid}', token=tok)
    if found:
        # strip default client scopes so the assertion carries only the NameID
        st, _ = S.call('PUT', f'/admin/realms/{REALM}/clients/{found[0]["id"]}', c, tok); print('update', cid, st)
        idp = found[0]['id']
    else:
        st, _ = S.call('POST', f'/admin/realms/{REALM}/clients', c, tok); print('create', cid, st)
        _, f2 = S.call('GET', f'/admin/realms/{REALM}/clients?clientId={cid}', token=tok); idp = f2[0]['id']
    for scope_type in ('default', 'optional'):
        _, scs = S.call('GET', f'/admin/realms/{REALM}/clients/{idp}/{scope_type}-client-scopes', token=tok) or (0, [])
        for sc in (scs or []):
            S.call('DELETE', f'/admin/realms/{REALM}/clients/{idp}/{scope_type}-client-scopes/{sc["id"]}', token=tok)
u = os.environ.get('RS_USER', 'attacker'); pw = os.environ.get('RS_PW', 'rs-pw-' + os.urandom(6).hex())
_, ex = S.call('GET', f'/admin/realms/{REALM}/users?username={u}', token=tok)
if not ex:
    S.call('POST', f'/admin/realms/{REALM}/users', {'username': u, 'enabled': True, 'email': u + '@example.test',
            'emailVerified': True, 'firstName': 'Rs', 'lastName': 'Tester'}, tok)
_, users = S.call('GET', f'/admin/realms/{REALM}/users?username={u}', token=tok); uid = users[0]['id']
S.call('PUT', f'/admin/realms/{REALM}/users/{uid}/reset-password', {'type': 'password', 'value': pw, 'temporary': False}, tok)
open(os.path.join(os.environ['RS_SC'], 'runa56-creds.env'), 'w').write(f'RS_USER={u}\nRS_PW={pw}\n')
x = urllib.request.urlopen(f'http://localhost:8080/realms/{REALM}/protocol/saml/descriptor', timeout=10).read().decode()
print('issuer: http://localhost:8080/realms/' + REALM)
print('cert fp sha256:', hashlib.sha256(base64.b64decode(re.findall(r'X509Certificate>([^<]+)<', x)[0])).hexdigest())
