"""OIDC Client built on Authlib, used unchanged in two versions: 1.6.5, affected by CVE-2025-68158
(GHSA-fg6f-75jq-6523), and 1.6.6, in which it is fixed. The vulnerability concerns the cache-backed
storage of the OAuth state: before 1.6.6, when a cache is supplied to the client registry, the callback
accepts any state present in the cache, without binding it to the browser session that started the flow;
1.6.6 requires the state to be bound to the session. This file only supplies such a cache and routes
/login and /cb to the library, which builds the authorization request (with state and nonce), stores the
state in the cache, and, at the callback, validates the state before exchanging the code for tokens.

Endpoints and credentials come from the environment, set by the harness from the local Keycloak. The
token request goes through the proxy named by HTTP_PROXY (the requests library that Authlib uses honors it).
"""
import os
from authlib.integrations.flask_client import OAuth
from flask import Flask, redirect


class Cache:
    """A process-wide cache, as an application backing the OAuth state with Redis or Memcached would use.
    This is the configuration that CVE-2025-68158 concerns; the store is shared across browser sessions."""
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
    name='kc',
    client_id=os.environ['CLIENT_ID'],
    client_secret=os.environ['CLIENT_SECRET'],
    server_metadata_url=os.environ['OIDC_DISCOVERY'],
    client_kwargs={'scope': 'openid profile'},
)
REDIRECT_URI = os.environ.get('REDIRECT_URI', 'http://localhost:5050/cb')


@app.get('/')
def index():
    return 'Authlib Client. /login to start.'


@app.get('/login')
def login():
    return oauth.kc.authorize_redirect(REDIRECT_URI)


@app.get('/cb')
def cb():
    try:
        oauth.kc.authorize_access_token()
    except Exception as e:                       # the library refused the callback or a later step failed
        return f'Callback rejected by the library ({type(e).__name__}).', 400
    return 'Login completed (ok).'
