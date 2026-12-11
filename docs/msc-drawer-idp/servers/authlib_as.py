"""Authorization server built with the Authlib release under test (Flask integration), as in Authlib's documentation:
authorization code grant, OIDC implicit and hybrid grants, one RSA key. Two registered clients (from env):
- CLIENT_ID (scope "openid profile"), the conforming client;
- RESTRICTED_ID (scope "profile" only), the client of CVE-2026-114619.
The authorization endpoint calls create_authorization_response for a logged-in user (consent is implied) and for an
anonymous user too, so that a request is validated before any login, as in the advisories. /login logs the test user
in and returns to "next". Test values only; the server listens on 127.0.0.1."""
import os, time, secrets
import sys; sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')); import msc_test_env as T   # MSC_TEST_SECRET
from flask import Flask, request, session, redirect, jsonify
from authlib.integrations.flask_oauth2 import AuthorizationServer
from authlib.oauth2.rfc6749 import grants, ClientMixin
from authlib.oauth2.rfc6749.errors import OAuth2Error
from authlib.oidc.core import grants as oidc_grants, UserInfo
from authlib.jose import JsonWebKey

ISS = os.environ.get('ISSUER', 'http://localhost:5060')
KEY = JsonWebKey.generate_key('RSA', 2048, is_private=True)
JWT_CONFIG = {'key': KEY.as_dict(is_private=True), 'alg': 'RS256', 'iss': ISS, 'exp': 3600}
app = Flask(__name__)
app.secret_key = secrets.token_hex(16)
USER = {'id': 1, 'name': 'tester'}


class Client(ClientMixin):
    def __init__(self, cid, secret, redirect_uris, scope):
        self.client_id, self.client_secret, self.redirect_uris, self.scope = cid, secret, redirect_uris, scope
    def get_client_id(self): return self.client_id
    def get_default_redirect_uri(self): return self.redirect_uris[0]
    def get_allowed_scope(self, scope):
        if not scope: return ''
        allowed = set(self.scope.split())
        return ' '.join(s for s in scope.split() if s in allowed)
    def check_redirect_uri(self, redirect_uri): return redirect_uri in self.redirect_uris
    def check_client_secret(self, s): return secrets.compare_digest(s, self.client_secret)
    def check_endpoint_auth_method(self, method, endpoint): return method in ('client_secret_basic', 'client_secret_post', 'none')
    def check_response_type(self, rt): return rt in ('code', 'id_token', 'id_token token', 'code id_token')
    def check_grant_type(self, gt): return gt in ('authorization_code', 'implicit')
    # older/newer releases call these names
    def has_client_secret(self): return True
    def check_token_endpoint_auth_method(self, m): return m in ('client_secret_basic', 'client_secret_post', 'none')


REDIRECTS = os.environ.get('REDIRECT_URIS', 'http://localhost:5070/cb').split()
CLIENTS = {c.client_id: c for c in (
    Client(os.environ.get('CLIENT_ID', 'msc-idp-client'), os.environ.get('CLIENT_SECRET') or T.secret(), REDIRECTS, 'openid profile'),
    Client(os.environ.get('RESTRICTED_ID', 'msc-idp-restricted'), os.environ.get('CLIENT_SECRET') or T.secret(), REDIRECTS, 'profile'))}
CODES, TOKENS = {}, []


class Code:
    def __init__(self, **kw): self.__dict__.update(kw)
    def get_redirect_uri(self): return self.redirect_uri
    def get_scope(self): return self.scope
    def get_nonce(self): return self.nonce
    def get_auth_time(self): return self.auth_time
    def get_acr(self): return None
    def get_amr(self): return None
    def is_expired(self): return time.time() > self.auth_time + 300


def user_info(user, scope):
    return UserInfo(sub=str(user['id']), name=user['name'])


class OpenIDCode(oidc_grants.OpenIDCode):
    def exists_nonce(self, nonce, req): return False
    def get_jwt_config(self, grant=None, *a): return JWT_CONFIG
    def generate_user_info(self, user, scope): return user_info(user, scope)


class CodeGrant(grants.AuthorizationCodeGrant):
    TOKEN_ENDPOINT_AUTH_METHODS = ['client_secret_basic', 'client_secret_post']
    def save_authorization_code(self, code, req):
        CODES[code] = Code(code=code, client_id=req.client.client_id, redirect_uri=req.redirect_uri, scope=req.scope,
                           nonce=req.data.get('nonce'), auth_time=time.time(), user=req.user)
    def query_authorization_code(self, code, client):
        c = CODES.get(code)
        return c if c and c.client_id == client.client_id else None
    def delete_authorization_code(self, c): CODES.pop(c.code, None)
    def authenticate_user(self, c): return c.user


class ImplicitGrant(oidc_grants.OpenIDImplicitGrant):
    def exists_nonce(self, nonce, req): return False
    def get_jwt_config(self, *a): return JWT_CONFIG
    def generate_user_info(self, user, scope): return user_info(user, scope)


class HybridGrant(oidc_grants.OpenIDHybridGrant):
    def save_authorization_code(self, code, req): CodeGrant.save_authorization_code(self, code, req)
    def exists_nonce(self, nonce, req): return False
    def get_jwt_config(self, *a): return JWT_CONFIG
    def generate_user_info(self, user, scope): return user_info(user, scope)


def save_token(token, req): TOKENS.append(token)


server = AuthorizationServer(app, query_client=CLIENTS.get, save_token=save_token)
server.register_grant(CodeGrant, [OpenIDCode(require_nonce=False)])
server.register_grant(ImplicitGrant)
server.register_grant(HybridGrant)


@app.route('/')
def index(): return 'authlib AS'


@app.route('/login')
def login():
    session['user'] = USER['id']
    return redirect(request.args.get('next', '/'))


@app.route('/authorize', methods=['GET', 'POST'])
def authorize():
    user = USER if session.get('user') else None
    if user is None and request.args.get('login') == '1':
        return redirect('/login?next=' + __import__('urllib.parse').parse.quote(request.full_path))
    return server.create_authorization_response(grant_user=user)


@app.route('/token', methods=['POST'])
def token(): return server.create_token_response()


@app.route('/jwks')
def jwks(): return jsonify({'keys': [KEY.as_dict()]})


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=int(os.environ.get('PORT', '5060')))
