"""Minimal OIDC Relying Party (Client) for the MSC Drawer study, standard library only.

Implements the Authorization Code Flow against the local Keycloak:
  GET /login  -> 302 to the authorization endpoint (response_type=code, client_id, redirect_uri, scope, state, nonce)
  GET /cb     -> checks state, then POSTs the code to the token endpoint (back-channel, HTTP Basic client auth)
  GET /       -> status page

Environment variables:
  CLIENT_ID        msc-rp (default) or msc-rp-lax
  CHECK_STATE      1 (default) verifies state; 0 skips the check (deliberately vulnerable, CSRF scenario)
  REDIRECT_URI     redirect_uri sent in the authorization request (default http://localhost:5050/cb)
  PROTOCOL         oidc (default) or oauth: plain OAuth 2.0 (RFC 6749), scope without openid and no nonce
  PKCE             none (default); s256: code_challenge (S256) in the authorization request and code_verifier in the
                   token request (RFC 7636); wrong: as s256, but the token request carries another verifier
  HTTP_PROXY       if set (e.g. http://127.0.0.1:8081), back-channel requests go through this proxy,
                   so that an interception proxy can capture the token request
"""
import base64, hashlib, http.cookies, http.server, json, os, secrets, ssl, sys, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ENV = dict(l.strip().split('=', 1) for l in open(os.path.join(HERE, '..', '.env')) if '=' in l and not l.startswith('#'))
ISSUER = os.environ.get('ISSUER', 'http://localhost:8080/realms/msc-study')
AUTH = ISSUER + '/protocol/openid-connect/auth'
TOKEN = ISSUER + '/protocol/openid-connect/token'
CLIENT_ID = os.environ.get('CLIENT_ID', 'msc-rp')
SECRET = ENV['RP_LAX_CLIENT_SECRET'] if CLIENT_ID == 'msc-rp-lax' else ENV['RP_CLIENT_SECRET']
RP_BASE = os.environ.get('RP_BASE', 'http://localhost:5050')   # https://localhost:5050 for the TLS runs
REDIRECT_URI = os.environ.get('REDIRECT_URI', RP_BASE + '/cb')
TLS_CERT, TLS_KEY, CA_FILE = os.environ.get('TLS_CERT'), os.environ.get('TLS_KEY'), os.environ.get('CA_FILE')
TOKEN_LOG = os.environ.get('TOKEN_LOG')   # if set, one line per token request sent, with its HTTP status (no values)


def log_token_request(status):
    if TOKEN_LOG:
        with open(TOKEN_LOG, 'a') as f:
            f.write(f'token request {status}\n')
CHECK_STATE = os.environ.get('CHECK_STATE', '1') == '1'
OAUTH = os.environ.get('PROTOCOL', 'oidc') == 'oauth'
PKCE = os.environ.get('PKCE', 'none')
CLIENT_AUTH = os.environ.get('CLIENT_AUTH', 'basic')   # basic (client_secret_basic) or post (client_secret_post)
PROXY = os.environ.get('HTTP_PROXY') or os.environ.get('http_proxy')
SESSIONS = {}
opener = urllib.request.build_opener(urllib.request.ProxyHandler({'http': PROXY, 'https': PROXY} if PROXY else {}),
                                     urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=CA_FILE)))


class Handler(http.server.BaseHTTPRequestHandler):
    def _session(self):
        c = http.cookies.SimpleCookie(self.headers.get('Cookie', ''))
        sid = c['sid'].value if 'sid' in c and c['sid'].value in SESSIONS else None
        return sid

    def _send(self, code, body, headers=()):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        if u.path == '/login':
            sid = secrets.token_urlsafe(16)
            state, nonce = secrets.token_urlsafe(16), secrets.token_urlsafe(16)
            SESSIONS[sid] = {'state': state, 'nonce': nonce}
            params = {'response_type': 'code', 'client_id': CLIENT_ID, 'redirect_uri': REDIRECT_URI,
                      'scope': 'openid profile', 'state': state, 'nonce': nonce}
            if PKCE != 'none':
                verifier = secrets.token_urlsafe(32)
                SESSIONS[sid]['verifier'] = verifier
                params['code_challenge'] = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
                params['code_challenge_method'] = 'S256'
            if OAUTH:                      # plain OAuth 2.0: no OIDC scope, no nonce
                params['scope'] = 'profile'
                del params['nonce']
            self._send(302, '', [('Location', AUTH + '?' + urllib.parse.urlencode(params)),
                                 ('Set-Cookie', f'sid={sid}; Path=/; HttpOnly')])
        elif u.path == '/cb':
            sid = self._session()
            if 'error' in q:
                return self._send(400, f"<p>Authorization error: {q['error']}</p>")
            if CHECK_STATE and (not sid or q.get('state') != SESSIONS[sid]['state']):
                return self._send(400, '<p>Invalid state: request rejected.</p>')
            form = {'grant_type': 'authorization_code', 'code': q.get('code', ''), 'redirect_uri': REDIRECT_URI}
            if PKCE != 'none':
                form['code_verifier'] = secrets.token_urlsafe(32) if PKCE == 'wrong' or not sid else SESSIONS[sid]['verifier']
            headers = {'Content-Type': 'application/x-www-form-urlencoded'}
            if CLIENT_AUTH == 'post':      # client_secret_post: credentials in the body, no Authorization header
                form.update({'client_id': CLIENT_ID, 'client_secret': SECRET})
            else:                          # client_secret_basic (default)
                headers['Authorization'] = 'Basic ' + base64.b64encode(f'{CLIENT_ID}:{SECRET}'.encode()).decode()
            req = urllib.request.Request(TOKEN, data=urllib.parse.urlencode(form).encode(), headers=headers)
            try:
                with opener.open(req, timeout=15) as r:
                    log_token_request(r.status)
                    tok = json.load(r)
                ok = 'access_token' in tok
                self._send(200 if ok else 502, f"<p>Login {'completed' if ok else 'failed'} "
                           f"(token_type={tok.get('token_type')}, id_token={'yes' if 'id_token' in tok else 'no'}).</p>")
            except urllib.error.HTTPError as e:
                log_token_request(e.code)
                self._send(502, f'<p>Token request failed: HTTP {e.code}</p>')
        else:
            self._send(200, f'<p>MSC study RP ({CLIENT_ID}, CHECK_STATE={int(CHECK_STATE)}). '
                            f'<a href="/login">Log in</a></p>')

    def log_message(self, fmt, *args):
        sys.stderr.write('RP %s\n' % (fmt % args))


if __name__ == '__main__':
    port = int(os.environ.get('PORT', '5050'))
    server = http.server.ThreadingHTTPServer(('127.0.0.1', port), Handler)
    if TLS_CERT:   # serve HTTPS with the test certificate
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(TLS_CERT, TLS_KEY)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
