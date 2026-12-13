"""Writes the realm import file of the case's own Keycloak (msc-rs-statepkce, started by this case on its own port).
Secrets are generated at run time and written only to the two files given as arguments (outside the repository):
realm.json (for the Keycloak import) and secrets.env (for the driver). Usage: gen_realm.py <realm.json> <secrets.env> (an existing secrets file is reused)"""
import json, os, secrets, sys

REALM, OP_PORT, KC_PORT, NATIVE_PORT = 'msc-rs-statepkce', 11252, 11253, 11254
# secrets are reused when the secrets file exists (so that the Keycloak can be recreated without changing the Clients)
old = dict(l.strip().split('=', 1) for l in open(sys.argv[2])) if os.path.exists(sys.argv[2]) else {}
sec = {'OP_CLIENT_ID': 'op-client', 'OP_CLIENT_SECRET': old.get('OP_CLIENT_SECRET') or secrets.token_urlsafe(24),
       'VICTIM': 'alice', 'VICTIM_PASSWORD': old.get('VICTIM_PASSWORD') or secrets.token_urlsafe(12),
       'ATTACKER': 'mallory', 'ATTACKER_PASSWORD': old.get('ATTACKER_PASSWORD') or secrets.token_urlsafe(12),
       'NATIVE_CLIENT_ID': 'native-app',
       'KC_BASE': f'http://localhost:{KC_PORT}', 'ISSUER': f'http://localhost:{KC_PORT}/realms/{REALM}'}
client = {'clientId': sec['OP_CLIENT_ID'], 'enabled': True, 'protocol': 'openid-connect', 'publicClient': False,
          'secret': sec['OP_CLIENT_SECRET'], 'standardFlowEnabled': True, 'directAccessGrantsEnabled': False,
          'redirectUris': [f'http://localhost:{OP_PORT}/oauth2/callback'], 'webOrigins': [f'http://localhost:{OP_PORT}']}
# the native application of case 2 (public Client, loopback redirect URI, RFC 8252); PKCE is not required by the server
native = {'clientId': sec['NATIVE_CLIENT_ID'], 'enabled': True, 'protocol': 'openid-connect', 'publicClient': True,
          'standardFlowEnabled': True, 'directAccessGrantsEnabled': False,
          'redirectUris': [f'http://localhost:{NATIVE_PORT}/cb', f'http://127.0.0.1:{NATIVE_PORT}/cb'], 'webOrigins': ['+']}


def user(name, pw, email):
    return {'username': name, 'enabled': True, 'email': email, 'emailVerified': True, 'firstName': name, 'lastName': 'Test',
            'credentials': [{'type': 'password', 'value': pw, 'temporary': False}]}


realm = {'realm': REALM, 'enabled': True, 'sslRequired': 'none', 'accessTokenLifespan': 300, 'clients': [client, native],
         'users': [user(sec['VICTIM'], sec['VICTIM_PASSWORD'], 'alice@example.test'),
                   user(sec['ATTACKER'], sec['ATTACKER_PASSWORD'], 'mallory@example.test')]}
with open(sys.argv[1], 'w') as f:
    json.dump(realm, f, indent=1)
with open(sys.argv[2], 'w') as f:  # written last: the values reused above
    for k, v in sec.items():
        f.write(f'{k}={v}\n')
os.chmod(sys.argv[1], 0o600); os.chmod(sys.argv[2], 0o600)
print('written')
