"""Creates or deletes the realm msc-rs-wsfed2 of the shared local Keycloak (127.0.0.1:8080). Only this realm is touched.
Admin credentials are read in memory from the repository Keycloak .env and never printed. Generated user passwords
are written only to the secrets file given on the command line (outside the repository).
Usage: kc_realm.py create <clients.json> <secrets-file> <cert-out.pem> | kc_realm.py delete"""
import base64, json, os, re, secrets, sys, urllib.parse, urllib.request, urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..', '..', '..', '..'))
ENV = dict(l.strip().split('=', 1) for l in open(os.path.join(REPO, 'docs', 'msc-drawer-conformance-keycloak', '.env'))
           if '=' in l and not l.startswith('#'))
KC, REALM = 'http://127.0.0.1:8080', 'msc-rs-wsfed2'


def call(method, path, body=None, token=None, form=False, raw=False):
    data = None if body is None else (urllib.parse.urlencode(body).encode() if form else json.dumps(body).encode())
    req = urllib.request.Request(KC + path, data=data, method=method)
    req.add_header('Content-Type', 'application/x-www-form-urlencoded' if form else 'application/json')
    if token:
        req.add_header('Authorization', 'Bearer ' + token)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            b = r.read()
            return r.status, (b if raw else (json.loads(b) if b else None))
    except urllib.error.HTTPError as e:
        return e.code, e.read()[:300]


def admin_token():
    _, t = call('POST', '/realms/master/protocol/openid-connect/token',
                {'grant_type': 'password', 'client_id': 'admin-cli', 'username': ENV['KC_ADMIN'],
                 'password': ENV['KC_ADMIN_PASSWORD']}, form=True)
    return t['access_token']


def delete(tok):
    print('delete realm', REALM, call('DELETE', '/admin/realms/' + REALM, token=tok)[0])


def create(clients_file, secrets_file, pem_out):
    tok = admin_token()
    delete(tok)
    pw = secrets.token_urlsafe(12)
    clients = json.load(open(clients_file))
    saml_clients = [{'clientId': c['clientId'], 'protocol': 'saml', 'enabled': True,
                     'redirectUris': c['redirectUris'], 'fullScopeAllowed': True,
                     'attributes': c['attributes'], 'protocolMappers': c.get('protocolMappers', [])} for c in clients]
    realm = {'realm': REALM, 'enabled': True, 'sslRequired': 'none', 'clients': saml_clients,
             'users': [
                 {'username': 'samltester', 'enabled': True, 'email': 'samltester@example.test', 'emailVerified': True,
                  'firstName': 'Sam', 'lastName': 'Tester', 'credentials': [{'type': 'password', 'value': pw, 'temporary': False}]},
                 {'username': 'victim', 'enabled': True, 'email': 'victim@example.test', 'emailVerified': True,
                  'firstName': 'Vic', 'lastName': 'Tim', 'credentials': [{'type': 'password', 'value': pw, 'temporary': False}]}]}
    st, _ = call('POST', '/admin/realms', realm, tok)
    print('create realm', REALM, st)
    assert st == 201, 'realm not created'
    with open(secrets_file, 'w') as f:
        f.write(f'SAML_USER=samltester\nSAML_PW={pw}\nVICTIM=victim\n')
    os.chmod(secrets_file, 0o600)
    _, raw = call('GET', f'/realms/{REALM}/protocol/saml/descriptor', raw=True)
    m = re.search(r'<(?:ds:)?X509Certificate>\s*([^<\s]+)\s*<', raw.decode())
    b64 = m.group(1)
    with open(pem_out, 'w') as f:
        f.write('-----BEGIN CERTIFICATE-----\n' + '\n'.join(b64[i:i + 64] for i in range(0, len(b64), 64)) + '\n-----END CERTIFICATE-----\n')
    print('idp cert written (PEM)')


if __name__ == '__main__':
    cmd = sys.argv[1]
    if cmd == 'create':
        create(sys.argv[2], sys.argv[3], sys.argv[4])
    elif cmd == 'delete':
        delete(admin_token())
