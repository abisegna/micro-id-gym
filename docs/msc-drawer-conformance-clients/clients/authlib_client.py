"""OIDC Client built on Authlib (Flask integration). The library builds the authorization request, checks the state,
sends the token request, and validates the ID Token; this file only routes /login and /cb to it."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common
from flask import Flask, session
from authlib.integrations.flask_client import OAuth

app = Flask(__name__)
app.secret_key = os.urandom(24)
oauth = OAuth(app)
oauth.register('kc', client_id=common.CLIENT_ID, client_secret=common.SECRET,
               server_metadata_url=common.ISSUER + '/.well-known/openid-configuration',
               client_kwargs={'scope': 'openid profile'})


@app.route('/')
def index():
    return '<p>Authlib Client. <a href="/login">Log in</a></p>'


@app.route('/login')
def login():
    return oauth.kc.authorize_redirect(common.REDIRECT_URI)


@app.route('/cb')
def cb():
    try:
        token = oauth.kc.authorize_access_token()
    except Exception as e:                       # the library refused the callback or the token request failed
        common.log(f'callback rejected {type(e).__name__}')
        return f'<p>Callback rejected by the library ({type(e).__name__}).</p>', 400
    common.log('callback completed')
    return f"<p>Login completed (id_token={'yes' if 'id_token' in token else 'no'}).</p>"


if __name__ == '__main__':
    app.run('127.0.0.1', 5050)
