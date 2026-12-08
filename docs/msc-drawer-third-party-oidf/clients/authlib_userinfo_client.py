"""Authlib Client for the OpenID Foundation conformance suite. It is ../../msc-drawer-known-cves/clients/
authlib_client.py (the same cache-backed registry, the same routes) with one addition: after a login that
the library accepts, the Client calls the UserInfo Endpoint, as an application that uses the profile of
the user does. The suite's RP tests end on that call (happy path) or on its absence (negative tests); a
Client that never calls UserInfo would pass every negative test without validating anything. All OIDC
handling, including the validation of the ID Token, is in the unmodified library (1.6.5 or 1.6.6).
"""
import os
from authlib.integrations.flask_client import OAuth
from flask import Flask


class Cache:
    """A process-wide cache shared across browser sessions (the configuration CVE-2025-68158 concerns)."""
    def __init__(self):
        self.d = {}

    def get(self, key):
        return self.d.get(key)

    def set(self, key, value, timeout=None):
        self.d[key] = value

    def delete(self, key):
        self.d.pop(key, None)


app = Flask(__name__)
app.secret_key = os.urandom(16)
oauth = OAuth(app, cache=Cache())
oauth.register(
    name='op',
    client_id=os.environ['CLIENT_ID'],
    client_secret=os.environ['CLIENT_SECRET'],
    server_metadata_url=os.environ['OIDC_DISCOVERY'],
    client_kwargs={'scope': 'openid profile'},
)
if os.environ.get('JWKS_FILTER') == '1':
    # Secondary configuration only: keep the keys that Authlib can import (known kty, and for EC a known
    # curve). The library's own signature and claim validation are unchanged.
    _fetch = oauth.op.fetch_jwk_set

    def _filtered(force=False):
        jwks = _fetch(force=force)
        keep = [k for k in jwks.get('keys', []) if k.get('kty') in ('RSA', 'oct', 'OKP')
                or (k.get('kty') == 'EC' and k.get('crv') in ('P-256', 'P-384', 'P-521', 'secp256k1'))]
        return dict(jwks, keys=keep)
    oauth.op.fetch_jwk_set = _filtered

REDIRECT_URI = os.environ.get('REDIRECT_URI', 'http://localhost:5050/cb')


@app.get('/')
def index():
    return 'Authlib Client. /login to start.'


@app.get('/login')
def login():
    return oauth.op.authorize_redirect(REDIRECT_URI)


@app.get('/cb')
def cb():
    try:
        token = oauth.op.authorize_access_token()
    except Exception as e:                       # the library refused the callback or the ID Token
        return f'Callback rejected by the library ({type(e).__name__}: {str(e)[:120]}).', 400
    try:
        info = oauth.op.userinfo(token=token)
    except Exception as e:
        return f'UserInfo request failed ({type(e).__name__}).', 400
    return f'Login completed (sub={info.get("sub")}).'
