"""Adds to the realm msc-study of the local Keycloak two Clients used by the variants, through the admin REST API:
  msc-rp-consent  as msc-rp, but the user must approve a consent screen
  msc-rp-public   public Client (no secret), PKCE with S256 required
and lets msc-rp, msc-rp-consent and msc-rp-public return to the Client after a logout. Test values from
../msc-drawer-conformance-keycloak/.env; prints only status lines. Idempotent.
With --revoke-consent it only withdraws the consent that the test user gave to msc-rp-consent, so that the next login
shows the consent screen again."""
import json, os, sys, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ENV = dict(l.strip().split('=', 1) for l in open(os.path.join(HERE, '..', 'msc-drawer-conformance-keycloak', '.env'))
           if '=' in l and not l.startswith('#'))
KC = 'http://localhost:8080'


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


_, tok = call('POST', '/realms/master/protocol/openid-connect/token',
              {'grant_type': 'password', 'client_id': 'admin-cli', 'username': ENV['KC_ADMIN'],
               'password': ENV['KC_ADMIN_PASSWORD']}, form=True)
tok = tok['access_token']
RP = 'http://localhost:5050'
if '--revoke-consent' in sys.argv:
    _, users = call('GET', '/admin/realms/msc-study/users?username=' + ENV['TEST_USER'], token=tok)
    status, _ = call('DELETE', f"/admin/realms/msc-study/users/{users[0]['id']}/consents/msc-rp-consent", token=tok)
    print('consent', 'revoked' if status == 204 else 'not present' if status == 404 else f'HTTP {status}')
    raise SystemExit(0)


def client(cid, **kw):
    c = {'clientId': cid, 'name': cid, 'enabled': True, 'protocol': 'openid-connect', 'standardFlowEnabled': True,
         'implicitFlowEnabled': False, 'directAccessGrantsEnabled': False, 'serviceAccountsEnabled': False,
         'redirectUris': [RP + '/cb'], 'webOrigins': [RP], 'rootUrl': RP,
         'attributes': {'post.logout.redirect.uris': RP + '/*'}}
    c.update(kw)
    return c


NEW = [client('msc-rp-consent', publicClient=False, secret=ENV['RP_CLIENT_SECRET'], consentRequired=True),
       client('msc-rp-public', publicClient=True,
              attributes={'post.logout.redirect.uris': RP + '/*', 'pkce.code.challenge.method': 'S256'})]
for c in NEW:
    status, _ = call('POST', '/admin/realms/msc-study/clients', c, tok)
    print(c['clientId'], 'created' if status == 201 else 'already present' if status == 409 else f'HTTP {status}')
_, found = call('GET', '/admin/realms/msc-study/clients?clientId=msc-rp', token=tok)
rep = found[0]
rep.setdefault('attributes', {})['post.logout.redirect.uris'] = RP + '/*'
status, _ = call('PUT', '/admin/realms/msc-study/clients/' + rep['id'], rep, tok)
print('msc-rp post-logout redirection:', 'set' if status == 204 else f'HTTP {status}')
