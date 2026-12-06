"""OIDC Client built on Authlib (Flask integration), as ../msc-drawer-conformance-clients/clients/authlib_client.py,
with switches for the legitimate variants of the login. The library builds the requests and validates the responses.

Environment: CLIENT_ID (msc-rp, msc-rp-consent, msc-rp-public), PUBLIC=1 (no client secret), PKCE=1 (S256),
AUTH_PARAMS (JSON object of further parameters of the authorization request), AFTER (comma-separated: userinfo, refresh).
"""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'msc-drawer-conformance-clients', 'clients'))
import common
from flask import Flask, redirect, session
from authlib.integrations.flask_client import OAuth

CLIENT_ID = os.environ.get('CLIENT_ID', common.CLIENT_ID)
PUBLIC = os.environ.get('PUBLIC') == '1'
AUTH_PARAMS = json.loads(os.environ.get('AUTH_PARAMS', '{}'))
AFTER = [a for a in os.environ.get('AFTER', '').split(',') if a]
kwargs = {'scope': 'openid profile'}
if os.environ.get('PKCE') == '1':
    kwargs['code_challenge_method'] = 'S256'
if PUBLIC:
    kwargs['token_endpoint_auth_method'] = 'none'

app = Flask(__name__)
app.secret_key = os.urandom(24)
oauth = OAuth(app)
oauth.register('kc', client_id=CLIENT_ID, client_secret=None if PUBLIC else common.SECRET,
               server_metadata_url=common.ISSUER + '/.well-known/openid-configuration', client_kwargs=kwargs)


@app.route('/')
def index():
    return '<p>Authlib Client (variants). <a href="/login">Log in</a></p>'


@app.route('/login')
def login():
    return oauth.kc.authorize_redirect(common.REDIRECT_URI, **AUTH_PARAMS)


@app.route('/cb', methods=['GET', 'POST'])
def cb():
    try:
        token = oauth.kc.authorize_access_token()
    except Exception as e:
        common.log(f'callback rejected {type(e).__name__}')
        return f'<p>Callback rejected by the library ({type(e).__name__}).</p>', 400
    common.log('callback completed')
    session['id_token'] = token.get('id_token')
    if 'userinfo' in AFTER:
        r = oauth.kc.userinfo(token=token)
        common.log('userinfo ' + ('ok' if r.get('sub') else 'failed'))
    if 'refresh' in AFTER:
        new = oauth.kc.fetch_access_token(grant_type='refresh_token', refresh_token=token['refresh_token'])
        common.log('refresh ' + ('ok' if 'access_token' in new else 'failed'))
    return f"<p>Login completed (id_token={'yes' if 'id_token' in token else 'no'}).</p>"


@app.route('/logout')
def logout():
    meta = oauth.kc.load_server_metadata()
    from urllib.parse import urlencode
    q = urlencode({'id_token_hint': session.pop('id_token', ''), 'post_logout_redirect_uri': 'http://localhost:5050/'})
    common.log('logout requested')
    return redirect(meta['end_session_endpoint'] + '?' + q)


if __name__ == '__main__':
    app.run('127.0.0.1', 5050)
