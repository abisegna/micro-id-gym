"""Shared by the three Clients: test values from ../msc-drawer-conformance-keycloak/.env, endpoints of the local
Keycloak (or of the local Dex, with IDP=dex), and a log, independent of MSC Logger, of the token requests that the library sends (status only)."""
import os, requests

HERE = os.path.dirname(os.path.abspath(__file__))
IDP = os.environ.get('IDP', 'keycloak')          # keycloak (default) or dex
_DEPLOYMENT = 'msc-drawer-conformance-dex' if IDP == 'dex' else 'msc-drawer-conformance-keycloak'
ENV = dict(l.strip().split('=', 1) for l in open(os.path.join(HERE, '..', '..', _DEPLOYMENT, '.env'))
           if '=' in l and not l.startswith('#'))
if IDP == 'dex':
    ISSUER = os.environ.get('ISSUER', 'http://localhost:5556/dex')
    AUTH, TOKEN, USERINFO, JWKS = ISSUER + '/auth', ISSUER + '/token', ISSUER + '/userinfo', ISSUER + '/keys'
else:
    ISSUER = os.environ.get('ISSUER', 'http://localhost:8080/realms/msc-study')
    AUTH = ISSUER + '/protocol/openid-connect/auth'
    TOKEN = ISSUER + '/protocol/openid-connect/token'
    USERINFO = ISSUER + '/protocol/openid-connect/userinfo'
    JWKS = ISSUER + '/protocol/openid-connect/certs'
CLIENT_ID = 'msc-rp'
SECRET = ENV['RP_CLIENT_SECRET']
REDIRECT_URI = 'http://localhost:5050/cb'
CLIENT_LOG = os.environ.get('CLIENT_LOG')


def log(line):
    if CLIENT_LOG:
        with open(CLIENT_LOG, 'a') as f:
            f.write(line + '\n')


_send = requests.Session.send


def _logged_send(self, request, **kw):
    response = _send(self, request, **kw)
    if request.method == 'POST' and request.url.split('?')[0] == TOKEN:
        log(f'token request {response.status_code}')
    return response


requests.Session.send = _logged_send
