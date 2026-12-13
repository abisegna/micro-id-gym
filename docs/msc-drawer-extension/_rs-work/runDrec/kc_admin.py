"""Keycloak admin helper for the saml-go case (realm msc-rs-runDrec only). Reads the admin login from the shared
Keycloak .env in memory; never prints it."""
import json, os, urllib.parse, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__))
DOCS = os.path.abspath(os.path.join(HERE, '..', '..', '..'))  # .../micro-id-gym/docs
ENV = dict(l.strip().split('=', 1) for l in open(os.path.join(DOCS, 'msc-drawer-conformance-keycloak', '.env')) if '=' in l and not l.startswith('#'))
KC = 'http://localhost:8080'
REALM = 'msc-rs-runDrec'

def call(method, path, body=None, token=None, form=False):
    data = None if body is None else (urllib.parse.urlencode(body).encode() if form else json.dumps(body).encode())
    req = urllib.request.Request(KC + path, data=data, method=method)
    req.add_header('Content-Type', 'application/x-www-form-urlencoded' if form else 'application/json')
    if token:
        req.add_header('Authorization', 'Bearer ' + token)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw and raw[:1] in b'{[' else raw)
    except urllib.error.HTTPError as e:
        return e.code, e.read()[:300]

def admin():
    _, t = call('POST', '/realms/master/protocol/openid-connect/token', {'grant_type': 'password', 'client_id': 'admin-cli',
                'username': ENV['KC_ADMIN'], 'password': ENV['KC_ADMIN_PASSWORD']}, form=True)
    return t['access_token']
