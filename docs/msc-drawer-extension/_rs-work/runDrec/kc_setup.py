"""Create (or ensure) the own realm msc-rs-runDrec on the shared Keycloak, a SAML SP client and one test user.
The test user password is random, written only to the scratchpad secrets.env (never the repo). Idempotent.
Usage: kc_setup.py <acs_url> <client_id>"""
import json, os, secrets, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kc_admin as K
import lib as L

ACS = sys.argv[1]
CID = sys.argv[2]
t = K.admin()

# realm
st, _ = K.call('GET', f'/admin/realms/{L.REALM}', token=t)
if st == 404:
    K.call('POST', '/admin/realms', {'realm': L.REALM, 'enabled': True}, token=t)
    print('realm created', L.REALM)
else:
    print('realm exists', L.REALM)

# SAML client
st, clients = K.call('GET', f'/admin/realms/{L.REALM}/clients?clientId={CID}', token=t)
rep = {
    'clientId': CID, 'protocol': 'saml', 'enabled': True,
    'redirectUris': [ACS], 'baseUrl': ACS,
    'attributes': {
        'saml.assertion.signature': 'true',
        'saml.server.signature': 'true',
        'saml.client.signature': 'false',
        'saml.authnstatement': 'true',
        'saml_name_id_format': 'username',
        'saml_force_name_id_format': 'true',
        'saml.signature.algorithm': 'RSA_SHA256',
        'saml_assertion_consumer_url_post': ACS,
        'saml_single_logout_service_url_post': ACS,
    },
}
if not clients:
    K.call('POST', f'/admin/realms/{L.REALM}/clients', rep, token=t)
    print('client created', CID)
else:
    K.call('PUT', f'/admin/realms/{L.REALM}/clients/{clients[0]["id"]}', {**clients[0], **rep}, token=t)
    print('client updated', CID)

# test user
USER = 'tester'
st, users = K.call('GET', f'/admin/realms/{L.REALM}/users?username={USER}', token=t)
pw = secrets.token_urlsafe(16)
if not users:
    K.call('POST', f'/admin/realms/{L.REALM}/users',
           {'username': USER, 'enabled': True, 'firstName': 'Test', 'lastName': 'User',
            'email': 'tester@example.test', 'emailVerified': True}, token=t)
    st, users = K.call('GET', f'/admin/realms/{L.REALM}/users?username={USER}', token=t)
uid = users[0]['id']
K.call('PUT', f'/admin/realms/{L.REALM}/users/{uid}/reset-password',
       {'type': 'password', 'value': pw, 'temporary': False}, token=t)
print('user ready', USER)

os.makedirs(L.SCRATCH, exist_ok=True)
with open(os.path.join(L.SCRATCH, 'secrets.env'), 'w') as f:
    f.write(f'TEST_USER={USER}\nTEST_USER_PASSWORD={pw}\n')
print('secrets written to scratchpad')
