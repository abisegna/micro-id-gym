"""Minimal external OpenID provider for I14 (Medplum, CVE-2026-53728): the identity provider of the Medplum
ClientApplication. Authorization code flow only; the test user is always signed in (consent implied); one registered
client (EXT_CLIENT_ID / EXT_CLIENT_SECRET, client_secret_basic or client_secret_post) with one redirect URI
(EXT_REDIRECT, Medplum's <baseUrl>auth/external), compared exactly; codes are single-use and bound to the client and
the redirect URI. The ID Token carries sub and email (EXT_EMAIL) and is signed HS256 with the client secret (Medplum
reads its claims only). The state is passed through unchanged, as any provider does. Test values only."""
import base64, hashlib, hmac, json, os, secrets, time, urllib.parse
import sys; sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')); import msc_test_env as T   # MSC_TEST_SECRET
from flask import Flask, request, redirect, jsonify

ISS = os.environ.get('ISSUER', 'http://localhost:5151')
CID = os.environ.get('EXT_CLIENT_ID', 'medplum')
SECRET = os.environ.get('EXT_CLIENT_SECRET') or T.secret()
REDIRECT = os.environ.get('EXT_REDIRECT', 'http://localhost:5152/auth/external')
EMAIL = os.environ.get('EXT_EMAIL', 'admin@example.com')
app = Flask(__name__)
CODES = {}


def b64(b): return base64.urlsafe_b64encode(b).rstrip(b'=').decode()


def id_token(nonce):
    now = int(time.time())
    claims = {'iss': ISS, 'sub': 'msc-idp-user-1', 'aud': CID, 'iat': now, 'exp': now + 300, 'email': EMAIL, 'email_verified': True}
    if nonce: claims['nonce'] = nonce
    head = b64(json.dumps({'alg': 'HS256', 'typ': 'JWT'}).encode()); body = b64(json.dumps(claims).encode())
    sig = b64(hmac.new(SECRET.encode(), f'{head}.{body}'.encode(), hashlib.sha256).digest())
    return f'{head}.{body}.{sig}'


@app.route('/')
def index(): return 'external idp'


@app.route('/authorize')
def authorize():
    a = request.args
    if a.get('client_id') != CID or a.get('redirect_uri') != REDIRECT:
        return 'invalid client_id or redirect_uri', 400
    if a.get('response_type') != 'code':
        return redirect(REDIRECT + '?' + urllib.parse.urlencode({'error': 'unsupported_response_type', 'state': a.get('state', '')}))
    code = secrets.token_urlsafe(24)
    CODES[code] = {'client_id': CID, 'redirect_uri': REDIRECT, 'nonce': a.get('nonce'), 'exp': time.time() + 120}
    q = {'code': code}
    if 'state' in a: q['state'] = a['state']
    return redirect(REDIRECT + '?' + urllib.parse.urlencode(q))


@app.route('/token', methods=['POST'])
def token():
    cid, sec = request.form.get('client_id'), request.form.get('client_secret')
    if request.authorization and request.authorization.type == 'basic':
        cid, sec = request.authorization.username, request.authorization.password
    if cid != CID or not sec or not hmac.compare_digest(sec, SECRET):
        return jsonify(error='invalid_client'), 401
    c = CODES.pop(request.form.get('code', ''), None)
    if request.form.get('grant_type') != 'authorization_code' or not c or c['exp'] < time.time() \
            or c['redirect_uri'] != request.form.get('redirect_uri'):
        return jsonify(error='invalid_grant'), 400
    return jsonify(access_token=secrets.token_urlsafe(24), token_type='Bearer', expires_in=300, id_token=id_token(c['nonce']))


if __name__ == '__main__':
    app.run(host=os.environ.get('HOST', '127.0.0.1'), port=int(os.environ.get('PORT', '5151')))
