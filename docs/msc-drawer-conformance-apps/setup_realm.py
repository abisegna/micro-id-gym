"""Registers at the local Keycloak (realm msc-study) one confidential Client for each unmodified application, and turns
on the event log of the realm, which records every code-to-token exchange. Test values from
../msc-drawer-conformance-keycloak/.env; prints only status lines. Idempotent.

  --events CLIENT_ID   prints the code-to-token events of the Client (type only), then clears the event log
"""
import json, os, sys, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ENV = dict(l.strip().split('=', 1) for l in open(os.path.join(HERE, '..', 'msc-drawer-conformance-keycloak', '.env'))
           if '=' in l and not l.startswith('#'))
KC = 'http://localhost:8080'
REDIRECTS = {'msc-oauth2-proxy': 'http://localhost:4180/oauth2/callback',
             'msc-grafana': 'http://localhost:3000/login/generic_oauth',
             'msc-gitea': 'http://localhost:3001/user/oauth2/keycloak/callback'}


def call(method, path, body=None, token=None, form=False):
    data = None if body is None else (urllib.parse.urlencode(body).encode() if form else json.dumps(body).encode())
    req = urllib.request.Request(KC + path, data=data, method=method)
    req.add_header('Content-Type', 'application/x-www-form-urlencoded' if form else 'application/json')
    if token:
        req.add_header('Authorization', 'Bearer ' + token)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            raw = r.read()
            return r.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        return e.code, None


def admin():
    _, tok = call('POST', '/realms/master/protocol/openid-connect/token',
                  {'grant_type': 'password', 'client_id': 'admin-cli', 'username': ENV['KC_ADMIN'],
                   'password': ENV['KC_ADMIN_PASSWORD']}, form=True)
    return tok['access_token']


def events(client_id, clear=True):
    """Types of the code-to-token events of the Client, oldest first; the log is then cleared."""
    tok = admin()
    _, ev = call('GET', '/admin/realms/msc-study/events?max=100&client=' + client_id, token=tok)
    types = [e['type'] for e in sorted(ev or [], key=lambda e: e['time']) if e['type'].startswith('CODE_TO_TOKEN')]
    if clear:
        call('DELETE', '/admin/realms/msc-study/events', token=tok)
    return types


if __name__ == '__main__':
    if '--events' in sys.argv:
        print(events(sys.argv[sys.argv.index('--events') + 1]))
        raise SystemExit(0)
    tok = admin()
    for cid, uri in REDIRECTS.items():
        base = uri.split('/', 3)[0] + '//' + uri.split('/')[2]
        c = {'clientId': cid, 'name': cid, 'enabled': True, 'protocol': 'openid-connect', 'standardFlowEnabled': True,
             'implicitFlowEnabled': False, 'directAccessGrantsEnabled': False, 'serviceAccountsEnabled': False,
             'publicClient': False, 'secret': ENV['RP_CLIENT_SECRET'], 'redirectUris': [uri], 'webOrigins': [base], 'rootUrl': base}
        status, _ = call('POST', '/admin/realms/msc-study/clients', c, tok)
        print(cid, 'created' if status == 201 else 'already present' if status == 409 else f'HTTP {status}')
    status, _ = call('PUT', '/admin/realms/msc-study/events/config',
                     {'eventsEnabled': True, 'enabledEventTypes': ['CODE_TO_TOKEN', 'CODE_TO_TOKEN_ERROR', 'LOGIN', 'LOGIN_ERROR']}, tok)
    print('event log:', 'on' if status == 204 else f'HTTP {status}')
