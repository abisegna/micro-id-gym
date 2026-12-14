"""Creates (create) or removes (delete) the realm msc-rs-runa78 of the run's OWN Keycloak container (127.0.0.1:13980;
the shared Keycloak on 8080 is not used). The admin credentials are read from the scratch file CXF_SCRATCH/secrets/kc-admin.env
in memory and never printed.
The generated test-user password is written only to the secrets file given as argument (scratchpad, outside the repo).
create: clients.json lists one SAML client per case (clientId = SP entityID, redirect = ACS).
Usage: kc_realm.py create <clients.json> <secrets-file> | kc_realm.py delete | kc_realm.py cert <out.der>"""
import base64, json, os, secrets, sys, urllib.parse, urllib.request, hashlib

HERE = os.path.dirname(os.path.abspath(__file__))
ENV = dict(l.strip().split('=', 1) for l in open(os.path.join(os.environ['CXF_SCRATCH'], 'secrets', 'kc-admin.env'))
           if '=' in l and not l.startswith('#'))
KC, REALM = 'http://127.0.0.1:13980', 'msc-rs-runa78'


def call(method, path, body=None, token=None, form=False, raw=False):
    data = None if body is None else (urllib.parse.urlencode(body).encode() if form else json.dumps(body).encode())
    req = urllib.request.Request(KC + path, data=data, method=method)
    req.add_header('Content-Type', 'application/x-www-form-urlencoded' if form else 'application/json')
    if token:
        req.add_header('Authorization', 'Bearer ' + token)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            body_ = r.read()
            if raw:
                return r.status, body_
            return r.status, (json.loads(body_) if body_ else None)
    except urllib.error.HTTPError as e:
        return e.code, e.read()[:300]


def admin_token():
    _, t = call('POST', '/realms/master/protocol/openid-connect/token',
                {'grant_type': 'password', 'client_id': 'admin-cli', 'username': ENV['KC_ADMIN'],
                 'password': ENV['KC_ADMIN_PASSWORD']}, form=True)
    return t['access_token']


def delete(tok):
    st = call('DELETE', '/admin/realms/' + REALM, token=tok)[0]
    print('delete realm', REALM, st)


def create(clients_file, secrets_file):
    tok = admin_token()
    delete(tok)
    pw = secrets.token_urlsafe(12)
    clients = json.load(open(clients_file))
    saml_clients = []
    for c in clients:
        saml_clients.append({'clientId': c['clientId'], 'protocol': 'saml', 'enabled': True,
                             'redirectUris': c['redirectUris'], 'fullScopeAllowed': True,
                             'attributes': c['attributes']})
    realm = {'realm': REALM, 'enabled': True, 'sslRequired': 'none',
             'clients': saml_clients,
             'users': [{'username': 'samltester', 'enabled': True, 'email': 'samltester@example.test',
                        'emailVerified': True, 'firstName': 'Sam', 'lastName': 'Tester',
                        'credentials': [{'type': 'password', 'value': pw, 'temporary': False}]}]}
    st, _ = call('POST', '/admin/realms', realm, tok)
    print('create realm', REALM, st)
    assert st == 201, 'realm not created'
    with open(secrets_file, 'w') as f:
        f.write(f'SAML_USER=samltester\nSAML_PW={pw}\n')
    os.chmod(secrets_file, 0o600)
    cert_out(os.path.join(os.path.dirname(secrets_file), 'idp-cert.der'))


def cert_out(out):
    st, raw = call('GET', f'/realms/{REALM}/protocol/saml/descriptor', raw=True)
    xml = raw.decode()
    import re
    m = re.search(r'<(?:ds:)?X509Certificate>\s*([^<\s]+)\s*<', xml)
    der = base64.b64decode(m.group(1))
    with open(out, 'wb') as f:
        f.write(der)
    print('cert sha256 (DER)', hashlib.sha256(der).hexdigest())
    print('cert b64 length', len(m.group(1)))


if __name__ == '__main__':
    cmd = sys.argv[1]
    if cmd == 'create':
        create(sys.argv[2], sys.argv[3])
    elif cmd == 'delete':
        delete(admin_token())
    elif cmd == 'cert':
        cert_out(sys.argv[2])
