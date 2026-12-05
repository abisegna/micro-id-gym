"""OIDC Client built on requests-oauthlib. The library builds the authorization request and sends the token request;
it checks the state only if the application passes the stored value back to it (as its documentation shows).
OMIT_STATE=1 reproduces an application that does not: the callback handler then gives the library only the code."""
import os, secrets, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ['OAUTHLIB_INSECURE_TRANSPORT'] = '1'  # the test deployment uses plain HTTP on localhost
import common
from flask import Flask, redirect, request, session
from requests_oauthlib import OAuth2Session

app = Flask(__name__)
app.secret_key = os.urandom(24)
OMIT_STATE = os.environ.get('OMIT_STATE') == '1'
SCOPE = ['openid', 'profile']


@app.route('/')
def index():
    return '<p>requests-oauthlib Client. <a href="/login">Log in</a></p>'


@app.route('/login')
def login():
    client = OAuth2Session(common.CLIENT_ID, redirect_uri=common.REDIRECT_URI, scope=SCOPE)
    url, state = client.authorization_url(common.AUTH, nonce=secrets.token_urlsafe(16))
    session['state'] = state
    return redirect(url)


@app.route('/cb')
def cb():
    try:
        if OMIT_STATE:
            client = OAuth2Session(common.CLIENT_ID, redirect_uri=common.REDIRECT_URI)
            token = client.fetch_token(common.TOKEN, client_secret=common.SECRET, code=request.args.get('code'))
        else:
            client = OAuth2Session(common.CLIENT_ID, redirect_uri=common.REDIRECT_URI, state=session.get('state'))
            token = client.fetch_token(common.TOKEN, client_secret=common.SECRET, authorization_response=request.url)
    except Exception as e:
        common.log(f'callback rejected {type(e).__name__}')
        return f'<p>Callback rejected by the library ({type(e).__name__}).</p>', 400
    common.log('callback completed')
    return f"<p>Login completed (id_token={'yes' if 'id_token' in token else 'no'}).</p>"


if __name__ == '__main__':
    app.run('127.0.0.1', 5050)
