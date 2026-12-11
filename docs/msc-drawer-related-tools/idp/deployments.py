"""Deployments of the IdP-side cases for the third-party tools (OAuch, OpenID Foundation conformance suite).

Each deployment starts the release under test exactly as the MSC Drawer harness does
(../../msc-drawer-idp/evaluation/<case>_eval.py: same image / virtual environment / server script, same client
configuration), with two differences that are the same on the affected and the fixed release:
- the host name is idp.localhost (resolves to 127.0.0.1 on the host; mapped to the Docker host inside the suite's
  container), so that the browser, OAuch and the suite reach the IdP under one issuer;
- the tools' redirect URIs are registered at the test client(s): OAuch's callback and the suite's callback.
Ports 5160-5189. Test values only."""
import json, os, re, subprocess, sys, time, urllib.parse
import requests

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')))
import msc_test_env  # test credentials come from MSC_TEST_PASSWORD and MSC_TEST_SECRET

HERE = os.path.dirname(os.path.abspath(__file__))
IDP = os.path.abspath(os.path.join(HERE, '..', '..', 'msc-drawer-idp'))
HOST = 'idp.localhost'
OAUCH_CB = 'https://localhost:5190/Callback'
OIDF_BASE = 'https://oidf.localhost:8443'
NODE22 = os.path.expanduser('~/.nvm/versions/node/v22.20.0/bin/node')
# several runs may go on at once, one per slot: TOOL_SLOT=0 (ports 5160-5169), 1 (5170-5179), 2 (5180-5189)
SLOT = int(os.environ.get('TOOL_SLOT', '0'))
def port(i): return 5160 + 10 * SLOT + i


def oidf_cb(alias): return f'{OIDF_BASE}/test/a/{alias}/callback'


def wait(url, tries=180, ok=lambda r: True):
    for _ in range(tries):
        try:
            r = requests.get(url, timeout=2)
            if ok(r): return True
        except Exception:
            pass
        time.sleep(0.5)
    return False


def kill_port(port):
    for p in subprocess.run(['lsof', '-ti', f'tcp:{port}', '-sTCP:LISTEN'], capture_output=True, text=True).stdout.split():
        subprocess.run(['kill', p])


class Proc:
    def __init__(self, p, port, log): self.p, self.port, self.log = p, port, log
    def stop(self):
        self.p.terminate()
        try: self.p.wait(10)
        except Exception: self.p.kill()
        kill_port(self.port)


class Container:
    def __init__(self, name, logpath): self.name, self.logpath = name, logpath
    def stop(self):
        r = subprocess.run(['docker', 'logs', self.name], capture_output=True, text=True)
        open(self.logpath, 'w').write(r.stdout + r.stderr)
        subprocess.run(['docker', 'rm', '-f', '-v', self.name], capture_output=True)


# ---------------------------------------------------------------- Authlib AS (I8, I9, I15)
class Authlib:
    """servers/authlib_as.py of the harness; clients msc-idp-client (openid profile) and msc-idp-restricted (profile),
    same secret; the harness registers REDIRECT_URIS for both."""
    PORT = port(0)
    kind = 'oidc'
    implicit = True
    def __init__(self, rel): self.rel = rel; self.base = f'http://{HOST}:{self.PORT}'
    def up(self, logdir, redirects):
        kill_port(self.PORT)
        env = dict(os.environ, PORT=str(self.PORT), ISSUER=self.base, REDIRECT_URIS=' '.join(redirects),
                   AUTHLIB_INSECURE_TRANSPORT='1')   # Authlib exempts only http://localhost; idp.localhost needs the flag
        p = subprocess.Popen([os.path.join(IDP, f'.venv-authlib-as-{self.rel}', 'bin', 'python'), 'authlib_as.py'],
                             cwd=os.path.join(IDP, 'servers'), env=env, stdout=open(os.path.join(logdir, 'server.log'), 'w'),
                             stderr=subprocess.STDOUT)
        assert wait(self.base + '/'), 'authlib not up'
        self.h = Proc(p, self.PORT, None)
    def down(self): self.h.stop()
    client = {'ClientId': 'msc-idp-client', 'ClientSecret': msc_test_env.secret(), 'Scope': 'openid profile'}
    alt = {'ClientId': 'msc-idp-restricted', 'ClientSecret': msc_test_env.secret(), 'Scope': 'profile'}
    def endpoints(self):
        return {'issuer': self.base, 'authorization_endpoint': self.base + '/authorize', 'token_endpoint': self.base + '/token',
                'jwks_uri': self.base + '/jwks'}
    def prelogin_playwright(self, ctx):
        pg = ctx.new_page(); pg.goto(self.base + '/login'); pg.close(); return 'GET /login'
    def browser_login_requests(self, s):
        s.get(self.base + '/login', timeout=30)
    popup = None


# ---------------------------------------------------------------- Pocket ID (I1, I2: v2.3.0/v2.4.0; I3: v2.8.0/v2.9.0)
class PocketID:
    """As evaluation/pocketid_eval.py: official image, user alice, client-a (callback pattern http://rp.test:*/cb),
    client-b (http://rp-b.test:5106/cb), both confidential, PKCE off; the tools' callbacks are added to both clients.
    APP_URL = http://idp.localhost:<port>. Sign-in: admin-generated one-time access token (/lc/<token>). The consent
    page of a first sign-in ('Sign in' button) is confirmed by the handler."""
    kind = 'oidc'
    def __init__(self, rel):
        self.rel = rel; self.PORT = port(1); self.base = f'http://{HOST}:{self.PORT}'; self.api = self.base + '/api'
        self.name = f'msc-relidp-pocketid-{SLOT}'
        env = dict(l.strip().split('=', 1) for l in open(os.path.join(IDP, '.deps', 'pocket-id', '.env')) if '=' in l)
        self.H = {'X-API-Key': env['APIKEY']}; self.env = env
    def up(self, logdir, redirects):
        self.logdir = logdir
        subprocess.run(['docker', 'rm', '-f', '-v', self.name], capture_output=True)
        p = self.PORT
        subprocess.run(['docker', 'run', '-d', '--name', self.name, '-p', f'127.0.0.1:{p}:{p}', '-e', f'PORT={p}',
                        '-e', f'APP_URL={self.base}', '-e', f"ENCRYPTION_KEY={self.env['ENCKEY']}", '-e', f"STATIC_API_KEY={self.env['APIKEY']}",
                        '-e', 'DISABLE_RATE_LIMITING=true', '-e', 'ANALYTICS_DISABLED=true', '-e', 'VERSION_CHECK_DISABLED=true',
                        f'ghcr.io/pocket-id/pocket-id:{self.rel}'], check=True, capture_output=True)
        assert wait(self.base + '/healthz'), 'pocket-id not ready'
        time.sleep(1)
        u = requests.post(self.api + '/users', headers=self.H, json={'username': 'alice', 'email': 'alice@example.test', 'firstName': 'Alice',
                          'lastName': 'Test', 'displayName': 'Alice Test', 'isAdmin': False}).json()
        self.uid = u['id']; self.secret = {}
        for cid, cbs in (('client-a', ['http://rp.test:*/cb'] + redirects), ('client-b', ['http://rp-b.test:5106/cb'] + redirects)):
            r = requests.post(self.api + '/oidc/clients', headers=self.H, json={'id': cid, 'name': cid, 'callbackURLs': cbs, 'isPublic': False, 'pkceEnabled': False})
            assert r.ok, r.text
            self.secret[cid] = requests.post(self.api + f'/oidc/clients/{cid}/secret', headers=self.H).json()['secret']
        # as the harness: alice has already signed in to both clients once (consent), with their registered callbacks
        sess = requests.Session()
        sess.post(self.api + '/one-time-access-token/' + self.ota())
        tok = sess.cookies.get('access_token')
        for cid, cb in (('client-a', 'http://rp.test:5105/cb'), ('client-b', 'http://rp-b.test:5106/cb')):
            r = requests.post(self.api + '/oidc/authorize', cookies={'access_token': tok}, json={'clientID': cid, 'scope': 'openid profile', 'callbackURL': cb})
            assert r.ok and 'code' in r.json(), r.text
        self.client = {'ClientId': 'client-a', 'ClientSecret': self.secret['client-a'], 'Scope': 'openid profile email'}
        self.alt = {'ClientId': 'client-b', 'ClientSecret': self.secret['client-b'], 'Scope': 'openid profile email'}
    def down(self): Container(self.name, os.path.join(self.logdir, 'server.log')).stop()
    def ota(self):
        r = requests.post(self.api + f'/users/{self.uid}/one-time-access-token', headers=self.H, json={'userId': self.uid, 'ttl': '15m'})
        return r.json()['token']
    def endpoints(self):
        return {'issuer': self.base, 'metadata': self.base + '/.well-known/openid-configuration',
                'authorization_endpoint': self.base + '/authorize', 'token_endpoint': self.api + '/oidc/token',
                'jwks_uri': self.base + '/.well-known/jwks.json', 'userinfo_endpoint': self.api + '/oidc/userinfo'}
    def prelogin_playwright(self, ctx):
        pg = ctx.new_page()
        with pg.expect_response(lambda r: '/api/one-time-access-token/' in r.url, timeout=15000) as resp:
            pg.goto(self.base + '/lc/' + self.ota(), wait_until='commit', timeout=15000)
        st = resp.value.status; pg.wait_for_timeout(500); pg.close()
        return f'one-time access token sign-in: {st}'
    @staticmethod
    def popup(pg):
        if not pg.url.split('?')[0].endswith('/authorize'): return None
        btn = pg.get_by_role('button', name='Sign in', exact=True)
        if btn.count() and btn.first.is_visible() and btn.first.is_enabled():
            btn.first.click(timeout=2000); return 'consent: Sign in'
        return None


# ---------------------------------------------------------------- Tinyauth (I4: v5.0.2 / v5.0.3)
class Tinyauth:
    """As evaluation/tinyauth_eval.py: official image, one user, clients A and B (client_secret_post in the harness).
    Adaptation (same on both releases): APPURL=https://auth.idp.localhost instead of https://auth.msc.localhost, so that
    the session cookie (Domain = APPURL host without its first label) is sent to idp.localhost, where the browser,
    OAuch and the suite reach the server. The issuer that Tinyauth puts in its tokens is the APPURL."""
    kind = 'oidc'
    USER, PASSWORD = 'msctest', msc_test_env.password()
    def __init__(self, rel):
        self.rel = rel; self.PORT = port(2); self.base = f'http://{HOST}:{self.PORT}'; self.name = f'msc-relidp-tinyauth-{SLOT}'
        self.client = {'ClientId': 'msc-client-a', 'ClientSecret': msc_test_env.secret(), 'Scope': 'openid profile email'}
        self.alt = {'ClientId': 'msc-client-b', 'ClientSecret': msc_test_env.secret(), 'Scope': 'openid profile email'}
    def up(self, logdir, redirects):
        self.logdir = logdir
        h = subprocess.run(['htpasswd', '-nbB', 'x', self.PASSWORD], capture_output=True, text=True, check=True).stdout.strip().split(':', 1)[1]
        subprocess.run(['docker', 'rm', '-f', self.name], capture_output=True)
        args = ['--appurl=https://auth.idp.localhost', '--analytics.enabled=false', '--resources.enabled=false', f'--auth.users={self.USER}:{h}']
        for k, c, r0 in (('a', self.client, 'http://localhost:5111/cb'), ('b', self.alt, 'http://localhost:5112/cb')):
            args += [f'--oidc.clients.{k}.clientid={c["ClientId"]}', f'--oidc.clients.{k}.clientsecret={c["ClientSecret"]}',
                     f'--oidc.clients.{k}.trustedredirecturis={",".join([r0] + redirects)}', f'--oidc.clients.{k}.name=Client {k.upper()}']
        subprocess.run(['docker', 'run', '-d', '--name', self.name, '-p', f'127.0.0.1:{self.PORT}:3000', 'ghcr.io/steveiliop56/tinyauth:' + self.rel] + args,
                       capture_output=True, check=True)
        assert wait(self.base + '/api/healthz'), 'tinyauth not up'
    def down(self): Container(self.name, os.path.join(self.logdir, 'server.log')).stop()
    def endpoints(self):
        return {'issuer': 'https://auth.idp.localhost', 'authorization_endpoint': self.base + '/authorize',
                'token_endpoint': self.base + '/api/oidc/token', 'userinfo_endpoint': self.base + '/api/oidc/userinfo',
                'jwks_uri': self.base + '/.well-known/jwks.json'}
    def prelogin_playwright(self, ctx):
        r = ctx.request.post(self.base + '/api/user/login', data={'username': self.USER, 'password': self.PASSWORD})
        return f'POST /api/user/login: {r.status}; cookies for idp.localhost: {len([c for c in ctx.cookies(self.base)])}'
    @staticmethod
    def popup(pg):
        # Tinyauth's page warns that it is reached on another domain than the APPURL ('Ignore'), then asks for consent
        # ('Authorize'): the tester's two clicks
        if '/authorize' not in pg.url: return None
        for name in ('Ignore', 'Authorize'):
            bt = pg.get_by_role('button', name=name, exact=True)
            if bt.count() and bt.first.is_visible() and bt.first.is_enabled():
                bt.first.click(timeout=2000); return 'clicked ' + name
        return None
    oauch_extra = {'ClientAuthenticationMechanism': 1}    # client_secret_post, as the harness
    oidf_client_auth = 'client_secret_post'


# ---------------------------------------------------------------- @node-oauth/oauth2-server (I5: 5.2.1 / 5.3.0)
class NodeOAuth2:
    """servers/node_oauth2_server.js of the harness (OAuth 2.0 only, no OpenID Connect: no ID Token, no discovery);
    the library has no login page (the browser counts as logged in)."""
    kind = 'oauth'
    def __init__(self, rel):
        self.rel = rel; self.PORT = port(3); self.base = f'http://{HOST}:{self.PORT}'
        self.client = {'ClientId': 'msc-idp-client', 'ClientSecret': msc_test_env.secret(), 'Scope': 'read'}
        self.alt = None
    def up(self, logdir, redirects):
        kill_port(self.PORT)
        env = dict(os.environ, PORT=str(self.PORT), REDIRECT_URIS=','.join(redirects), CLIENT_ID=self.client['ClientId'],
                   CLIENT_SECRET=self.client['ClientSecret'], NODE_PATH=os.path.join(IDP, '.deps', f'oauth2-server-{self.rel}', 'node_modules'))
        p = subprocess.Popen([NODE22, 'node_oauth2_server.js'], cwd=os.path.join(IDP, 'servers'), env=env,
                             stdout=open(os.path.join(logdir, 'server.log'), 'w'), stderr=subprocess.STDOUT)
        assert wait(self.base + '/'), 'node server not up'
        self.h = Proc(p, self.PORT, None)
    def down(self): self.h.stop()
    def endpoints(self):
        return {'issuer': self.base, 'authorization_endpoint': self.base + '/authorize', 'token_endpoint': self.base + '/token'}
    def prelogin_playwright(self, ctx): return 'none (no login page)'
    popup = None
    oauch_extra = {'PKCEDefault': 2}    # the library implements PKCE (S256), the subject of the advisory
    oidf_modules = ['oidcc-server', 'oidcc-ensure-request-with-valid-pkce-succeeds', 'oidcc-codereuse']


# ---------------------------------------------------------------- Spring Authorization Server (I10: 1.5.7 / 1.5.8)
class Spring:
    """.deps/spring-as/<release>/target/spring-as-0.jar of the harness (default Boot authorization server, one client,
    form login of the test user, no consent); ISSUER = http://idp.localhost:<port>; REDIRECT_URIS = the tools' callbacks
    plus the harness's."""
    kind = 'oidc'
    USER, PASSWORD = 'tester', msc_test_env.password()
    def __init__(self, rel):
        self.rel = rel; self.PORT = port(4); self.base = f'http://{HOST}:{self.PORT}'
        self.client = {'ClientId': 'msc-idp-client', 'ClientSecret': msc_test_env.secret(), 'Scope': 'openid profile'}
        self.alt = None
    def up(self, logdir, redirects):
        kill_port(self.PORT)
        j17 = subprocess.run(['/usr/libexec/java_home', '-v', '17'], capture_output=True, text=True).stdout.strip()
        env = dict(os.environ, PORT=str(self.PORT), ISSUER=self.base, REDIRECT_URIS=','.join(['http://localhost:5141/cb'] + redirects),
                   USER_PASSWORD=self.PASSWORD, JAVA_HOME=j17)
        p = subprocess.Popen([os.path.join(j17, 'bin', 'java'), '-jar', 'target/spring-as-0.jar'], cwd=os.path.join(IDP, '.deps', 'spring-as', self.rel),
                             env=env, stdout=open(os.path.join(logdir, 'server.log'), 'w'), stderr=subprocess.STDOUT)
        assert wait(self.base + '/.well-known/openid-configuration', ok=lambda r: r.status_code == 200), 'spring not up'
        self.h = Proc(p, self.PORT, None)
    def down(self): self.h.stop()
    def endpoints(self):
        m = requests.get(self.base + '/.well-known/openid-configuration', timeout=10).json()
        return {'issuer': m['issuer'], 'metadata': self.base + '/.well-known/openid-configuration', 'authorization_endpoint': m['authorization_endpoint'],
                'token_endpoint': m['token_endpoint'], 'jwks_uri': m['jwks_uri'], 'userinfo_endpoint': m.get('userinfo_endpoint'),
                'revocation_endpoint': m.get('revocation_endpoint')}
    def _login(self, pg):
        pg.fill('input[name=username]', self.USER); pg.fill('input[name=password]', self.PASSWORD)
        pg.click('button[type=submit]')
    def prelogin_playwright(self, ctx):
        pg = ctx.new_page(); pg.goto(self.base + '/login'); self._login(pg); pg.wait_for_load_state(); u = pg.url; pg.close()
        return 'form login -> ' + u
    def popup(self, pg):
        if pg.url.split('?')[0] == self.base + '/login' and pg.locator('input[name=username]').count():
            self._login(pg); return 'form login'
        return None
    oauch_extra = {'PKCEDefault': 2}


# ---------------------------------------------------------------- @better-auth/oauth-provider (I11: 1.6.11 / 1.7.0)
class BetterAuth:
    """idp/servers/better_auth_as_tools.mjs (the harness's server with BASE_URL and a list of redirect URIs), run from
    .deps/better-auth-<release>; the test user signs in through /api/auth/sign-in/email; the client skips consent.
    1.7.x accepts for a confidential client only https redirect URIs on a non-loopback host, so OAuch's callback is
    registered as https://oauch.localhost:5190/Callback (OAuch serves it under any host name)."""
    kind = 'oidc'
    EMAIL, PASSWORD = 'alice@example.test', msc_test_env.password()
    oauch_callback = 'https://oauch.localhost:5190/Callback'
    extra_redirects = ['https://client.example/cb']
    def __init__(self, rel):
        self.rel = rel; self.PORT = port(5); self.base = f'http://{HOST}:{self.PORT}'
        self.client = {'ClientId': 'msc-idp-client', 'ClientSecret': msc_test_env.secret(), 'Scope': 'openid profile email'}
        self.alt = None
    def up(self, logdir, redirects):
        import shutil
        kill_port(self.PORT)
        dep = os.path.join(IDP, '.deps', f'better-auth-{self.rel}')
        shutil.copy(os.path.join(HERE, 'servers', 'better_auth_as_tools.mjs'), dep)
        env = dict(os.environ, PORT=str(self.PORT), BASE_URL=self.base, REDIRECT_URI=','.join(redirects),
                   RESOURCES=f'http://localhost:5133/api,http://localhost:5134/api', CLIENT_ID=self.client['ClientId'],
                   CLIENT_SECRET=self.client['ClientSecret'], TEST_EMAIL=self.EMAIL, TEST_PASSWORD=self.PASSWORD)
        p = subprocess.Popen([NODE22, 'better_auth_as_tools.mjs'], cwd=dep, env=env, stdout=open(os.path.join(logdir, 'server.log'), 'w'),
                             stderr=subprocess.STDOUT)
        assert wait(self.base + '/'), 'better-auth not up'
        self.h = Proc(p, self.PORT, None)
    def down(self): self.h.stop()
    def endpoints(self):
        md = self.base + '/api/auth/.well-known/openid-configuration'
        try:
            m = requests.get(md, timeout=10); m = m.json() if m.ok else {}
        except Exception: m = {}
        if not m:
            md = self.base + '/.well-known/openid-configuration/api/auth'
            try: m = requests.get(md, timeout=10).json()
            except Exception: m = {}
        return {'issuer': m.get('issuer', self.base + '/api/auth'), 'metadata': md if m else None,
                'authorization_endpoint': m.get('authorization_endpoint', self.base + '/api/auth/oauth2/authorize'),
                'token_endpoint': m.get('token_endpoint', self.base + '/api/auth/oauth2/token'),
                'jwks_uri': m.get('jwks_uri', self.base + '/api/auth/jwks'),
                # the same endpoints on both releases even where a release publishes no discovery document
                'userinfo_endpoint': m.get('userinfo_endpoint', self.base + '/api/auth/oauth2/userinfo')}
    def prelogin_playwright(self, ctx):
        r = ctx.request.post(self.base + '/api/auth/sign-in/email', data={'email': self.EMAIL, 'password': self.PASSWORD},
                             headers={'Origin': self.base})
        return f'sign-in/email: {r.status}'
    popup = None
    oauch_extra = {'PKCEDefault': 2}


# ---------------------------------------------------------------- Authorizer (I12: 2.0.1 / 2.1.0)
class Authorizer:
    """As evaluation/authorizer_eval.py: image lakhansamani/authorizer, SQLite in the container, client id/secret by
    flags; --allowed-origins lists the harness's Client origin and the tools' origins (OAuch, the suite). The test user
    signs up through /graphql (which signs it in)."""
    kind = 'oidc'
    EMAIL, PASSWORD = 'tester@example.test', msc_test_env.password()
    def __init__(self, rel):
        self.rel = rel; self.PORT = port(6); self.base = f'http://{HOST}:{self.PORT}'; self.name = f'msc-relidp-authorizer-{SLOT}'
        self.client = {'ClientId': 'msc-authorizer-client', 'ClientSecret': msc_test_env.secret(), 'Scope': 'openid profile email'}
        self.alt = None
    def up(self, logdir, redirects):
        self.logdir = logdir
        origins = ['http://localhost:5114'] + sorted({urllib.parse.urlsplit(r).scheme + '://' + urllib.parse.urlsplit(r).netloc for r in redirects})
        subprocess.run(['docker', 'rm', '-f', self.name], capture_output=True)
        subprocess.run(['docker', 'run', '-d', '--name', self.name, '-u', 'root', '-p', f'127.0.0.1:{self.PORT}:8080', 'lakhansamani/authorizer:' + self.rel,
                        '--database-type=sqlite', '--database-url=/tmp/data.db', f'--client-id={self.client["ClientId"]}',
                        f'--client-secret={self.client["ClientSecret"]}', '--admin-secret=' + msc_test_env.secret(), '--jwt-type=HS256',
                        '--jwt-secret=' + msc_test_env.secret(), '--allowed-origins=' + ','.join(origins), '--env=development'],
                       capture_output=True, check=True)
        assert wait(self.base + '/healthz'), 'authorizer not up'      # as the harness: any answer
        self.origins = origins
    def down(self): Container(self.name, os.path.join(self.logdir, 'server.log')).stop()
    def endpoints(self):
        m = requests.get(self.base + '/.well-known/openid-configuration', timeout=10).json()
        return {'issuer': m['issuer'], 'metadata': self.base + '/.well-known/openid-configuration', 'authorization_endpoint': m['authorization_endpoint'],
                'token_endpoint': m['token_endpoint'], 'jwks_uri': m.get('jwks_uri'), 'userinfo_endpoint': m.get('userinfo_endpoint')}
    def prelogin_playwright(self, ctx):
        q = 'mutation{signup(params:{email:"%s",password:"%s",confirm_password:"%s"}){message}}' % (self.EMAIL, self.PASSWORD, self.PASSWORD)
        r = ctx.request.post(self.base + '/graphql', data={'query': q}, headers={'Origin': 'http://localhost:5114'})
        if 'already' in r.text():
            q = 'mutation{login(params:{email:"%s",password:"%s"}){message}}' % (self.EMAIL, self.PASSWORD)
            r = ctx.request.post(self.base + '/graphql', data={'query': q}, headers={'Origin': 'http://localhost:5114'})
        # as the harness's cookie_hook: Authorizer rotates its Secure, SameSite=None session cookie at every /authorize,
        # which the browser does not store over plain http; the latest value is copied into the cookie jar
        def keep(resp):
            if f':{self.PORT}/' not in resp.url: return
            for h in resp.headers_array():
                if h['name'].lower() == 'set-cookie':
                    k, v = h['value'].split(';', 1)[0].split('=', 1)
                    try: ctx.add_cookies([{'name': k.strip(), 'value': v, 'domain': HOST, 'path': '/'}])
                    except Exception: pass
        ctx.on('response', keep)
        return f'graphql signup/login: {r.status} {r.text()[:80]}; cookies: {[c["name"] + "@" + c["domain"] for c in ctx.cookies()]}'
    popup = None


# ---------------------------------------------------------------- Backstage auth backend (I13: 1.52.1 / 1.53.0)
class Backstage:
    """servers/backstage_as of the harness (auth plugin, guest provider, experimental dynamic client registration with
    the allowlist pattern https://*.example.com/callback, consent plugin that approves for the signed-in user),
    node_modules in .deps/I13/<release> (all @backstage packages pinned to the release manifest). Loaded after the
    harness's app-config.yaml: idp/servers/backstage-app-config-tools.yaml (host idp.localhost; the allowlist also admits
    the tools' callbacks). The tools have no dynamic registration step of their own for this server: two clients are
    registered through /api/auth/v1/register before each run with the tools' callbacks (outside the tools). The
    browser's sign-in is the guest token, sent as a bearer header on its requests to the backend (as the harness)."""
    kind = 'oidc'
    PATTERN = 'https://*.example.com/callback'
    def __init__(self, rel):
        self.rel = rel; self.PORT = port(7); self.base = f'http://{HOST}:{self.PORT}'; self.api = self.base + '/api'
    def up(self, logdir, redirects):
        kill_port(self.PORT)
        nb = os.path.dirname(NODE22)
        env = dict(os.environ, NODE_ENV='development', PORT=str(self.PORT), PATTERN=self.PATTERN,
                   NODE_PATH=os.path.join(IDP, '.deps', 'I13', self.rel, 'node_modules'), PATH=nb + os.pathsep + os.environ.get('PATH', ''))
        p = subprocess.Popen(['node', 'index.js', '--config', 'app-config.yaml', '--config', os.path.join(HERE, 'servers', 'backstage-app-config-tools.yaml')],
                             cwd=os.path.join(IDP, 'servers', 'backstage_as'), env=env, stdout=open(os.path.join(logdir, 'server.log'), 'w'), stderr=subprocess.STDOUT)
        assert wait(self.api + '/auth/.well-known/openid-configuration', ok=lambda r: r.status_code == 200), 'backstage not up'
        self.h = Proc(p, self.PORT, None)
        cl = []
        for n in ('msc-tool-client', 'msc-tool-client-2'):
            r = requests.post(self.api + '/auth/v1/register', json={'client_name': n, 'redirect_uris': redirects}, timeout=30)
            assert r.status_code == 201, r.text
            j = r.json(); cl.append({'ClientId': j['client_id'], 'ClientSecret': j.get('client_secret', ''), 'Scope': 'openid'})
        self.client, self.alt = cl
        self.token = requests.get(self.api + '/auth/guest/refresh', headers={'X-Requested-With': 'XMLHttpRequest'}, timeout=30).json()['backstageIdentity']['token']
    def down(self): self.h.stop()
    def endpoints(self):
        md = self.api + '/auth/.well-known/openid-configuration'; m = requests.get(md, timeout=10).json()
        return {'issuer': m['issuer'], 'metadata': md, 'authorization_endpoint': m['authorization_endpoint'], 'token_endpoint': m['token_endpoint'],
                'jwks_uri': m['jwks_uri'], 'userinfo_endpoint': m.get('userinfo_endpoint'), 'revocation_endpoint': m.get('revocation_endpoint')}
    def extra_headers(self):
        return {f'http://{HOST}:{self.PORT}/**': {'authorization': 'Bearer ' + self.token}}
    def prelogin_playwright(self, ctx): return 'guest token as bearer header (extra_headers)'
    popup = None
    oauch_extra = {'PKCEDefault': 2}


# ---------------------------------------------------------------- Medplum (I14: 5.1.5 / 5.1.6)
class Medplum:
    """As evaluation/medplum_as_eval.py: medplum/medplum-server:<release> with postgres:16 and redis:7-alpine (own
    containers msc-relidp-I14-*-<slot>, removed by down()), the external OpenID provider servers/medplum_ext_idp.py
    (run with .venv-authlib-as-1.6.12), and the ClientApplication 'msc-idp-client' with redirectUris [the bare origin
    http://app.medplum-client.test, the tools' callbacks] and identityProvider = the external provider. Base URL
    http://idp.localhost:<port>/. As in the harness, the Medplum app (SPA) is not deployed: the browser emulates its
    OAuth page by turning the redirect of /oauth2/authorize to the app into the navigation that
    MedplumClient.signInWithExternalAuth makes (provider's authorize URL with state = JSON of the login request)."""
    kind = 'oidc'
    APP = 'app.medplum.test'
    REDIRECT = 'http://app.medplum-client.test'
    ADMIN_CLIENT, ADMIN_SECRET = '3f1d2c4b-5a6e-4f70-8a9b-0c1d2e3f4a5b', msc_test_env.secret()
    EXT_CLIENT, EXT_SECRET = 'medplum', msc_test_env.secret()
    def __init__(self, rel):
        self.rel = rel; self.PORT, self.IDP_PORT = port(8), port(9)
        self.base = f'http://{HOST}:{self.PORT}'; self.idp = f'http://{HOST}:{self.IDP_PORT}'
        s = f'-{SLOT}'; self.NET, self.PG, self.REDIS, self.SRV = 'msc-relidp-I14-net' + s, 'msc-relidp-I14-pg' + s, 'msc-relidp-I14-redis' + s, 'msc-relidp-I14-srv' + s
        self.alt = None
    def sh(self, *a, check=False): return subprocess.run(list(a), capture_output=True, text=True, check=check)
    def up(self, logdir, redirects):
        self.logdir = logdir
        for c in (self.SRV, self.REDIS, self.PG): self.sh('docker', 'rm', '-f', '-v', c)
        self.sh('docker', 'network', 'rm', self.NET); self.sh('docker', 'network', 'create', self.NET, check=True)
        self.sh('docker', 'run', '-d', '--name', self.PG, '--network', self.NET, '-e', 'POSTGRES_USER=medplum', '-e', 'POSTGRES_PASSWORD=' + msc_test_env.password(),
                '-e', 'POSTGRES_DB=medplum', 'postgres:16', check=True)
        self.sh('docker', 'run', '-d', '--name', self.REDIS, '--network', self.NET, 'redis:7-alpine', check=True)
        for _ in range(90):
            if self.sh('docker', 'exec', self.PG, 'pg_isready', '-U', 'medplum').returncode == 0: break
            time.sleep(1)
        time.sleep(3)
        kill_port(self.IDP_PORT)
        env = dict(os.environ, PORT=str(self.IDP_PORT), ISSUER=self.idp, EXT_CLIENT_ID=self.EXT_CLIENT, EXT_CLIENT_SECRET=self.EXT_SECRET,
                   EXT_REDIRECT=self.base + '/auth/external', EXT_EMAIL='admin@example.com')
        self.idp_p = subprocess.Popen([os.path.join(IDP, '.venv-authlib-as-1.6.12', 'bin', 'python'), 'medplum_ext_idp.py'], cwd=os.path.join(IDP, 'servers'),
                                      env=env, stdout=open(os.path.join(logdir, 'idp.log'), 'w'), stderr=subprocess.STDOUT)
        e = {'MEDPLUM_PORT': '8103', 'MEDPLUM_BASE_URL': self.base + '/', 'MEDPLUM_APP_BASE_URL': f'http://{self.APP}/',
             'MEDPLUM_BINARY_STORAGE': 'file:./binary/', 'MEDPLUM_SUPPORT_EMAIL': 'support@example.com',
             'MEDPLUM_DATABASE_HOST': self.PG, 'MEDPLUM_DATABASE_PORT': '5432', 'MEDPLUM_DATABASE_DBNAME': 'medplum',
             'MEDPLUM_DATABASE_USERNAME': 'medplum', 'MEDPLUM_DATABASE_PASSWORD': msc_test_env.password(),
             'MEDPLUM_REDIS_HOST': self.REDIS, 'MEDPLUM_REDIS_PORT': '6379',
             'MEDPLUM_DEFAULT_SUPER_ADMIN_CLIENT_ID': self.ADMIN_CLIENT, 'MEDPLUM_DEFAULT_SUPER_ADMIN_CLIENT_SECRET': self.ADMIN_SECRET}
        args = ['docker', 'run', '-d', '--name', self.SRV, '--network', self.NET, '-p', f'127.0.0.1:{self.PORT}:8103', '--add-host', 'host.docker.internal:host-gateway']
        for k, v in e.items(): args += ['-e', f'{k}={v}']
        self.sh(*args, f'medplum/medplum-server:{self.rel}', 'env', check=True)
        assert wait(self.base + '/healthcheck', tries=1200, ok=lambda r: r.status_code == 200), 'medplum not up'
        s = requests.Session(); s.trust_env = False
        tok = s.post(self.base + '/oauth2/token', data={'grant_type': 'client_credentials', 'client_id': self.ADMIN_CLIENT, 'client_secret': self.ADMIN_SECRET}, timeout=60).json()['access_token']
        h = {'Authorization': 'Bearer ' + tok, 'Content-Type': 'application/fhir+json'}
        ca = {'resourceType': 'ClientApplication', 'name': 'msc-idp-client', 'redirectUris': [self.REDIRECT] + redirects,
              'identityProvider': {'authorizeUrl': self.idp + '/authorize', 'tokenUrl': f'http://host.docker.internal:{self.IDP_PORT}/token',
                                   'userInfoUrl': f'http://host.docker.internal:{self.IDP_PORT}/userinfo', 'clientId': self.EXT_CLIENT, 'clientSecret': self.EXT_SECRET}}
        r = s.post(self.base + '/fhir/R4/ClientApplication', headers=h, data=json.dumps(ca), timeout=60).json()
        self.client = {'ClientId': r['id'], 'ClientSecret': r.get('secret', ''), 'Scope': 'openid profile email'}
    def down(self):
        open(os.path.join(self.logdir, 'server.log'), 'w').write(self.sh('docker', 'logs', self.SRV).stdout + self.sh('docker', 'logs', self.SRV).stderr)
        self.idp_p.terminate(); kill_port(self.IDP_PORT)
        for c in (self.SRV, self.REDIS, self.PG): self.sh('docker', 'rm', '-f', '-v', c)
        self.sh('docker', 'network', 'rm', self.NET)
    def endpoints(self):
        md = self.base + '/.well-known/openid-configuration'; m = requests.get(md, timeout=10).json()
        return {'issuer': m['issuer'], 'metadata': md, 'authorization_endpoint': m['authorization_endpoint'], 'token_endpoint': m['token_endpoint'],
                'jwks_uri': m.get('jwks_uri'), 'userinfo_endpoint': m.get('userinfo_endpoint')}
    def prelogin_playwright(self, ctx):
        def app_page(route):
            # the Medplum app's OAuth page for a client with an identityProvider (MedplumClient.getExternalAuthRedirectUri)
            q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(route.request.url).query))
            login = {k: v for k, v in {'clientId': q.get('client_id'), 'redirectUri': q.get('redirect_uri'), 'scope': q.get('scope'),
                     'nonce': q.get('nonce'), 'codeChallenge': q.get('code_challenge'), 'codeChallengeMethod': q.get('code_challenge_method'),
                     'launch': q.get('launch')}.items() if v}
            ext = {'response_type': 'code', 'client_id': self.EXT_CLIENT, 'redirect_uri': self.base + '/auth/external',
                   'scope': login.get('scope') or 'openid profile email', 'state': json.dumps(login, separators=(',', ':'))}
            if login.get('codeChallenge'):
                ext.update(code_challenge=login['codeChallenge'], code_challenge_method=login.get('codeChallengeMethod', 'S256'))
            route.fulfill(status=302, headers={'Location': self.idp + '/authorize?' + urllib.parse.urlencode(ext)})
        ctx.route(lambda u: urllib.parse.urlsplit(u).hostname == self.APP, app_page)
        # Playwright does not route a request reached through a redirect, so Medplum's 302 to the app page is
        # followed here: the authorize response is fetched without redirects and a redirect to the app page is
        # answered with the external provider URL the app page would produce
        class R:  # minimal route-like object for app_page
            def __init__(self, url, real): self.request = type('Q', (), {'url': url})(); self.real = real
            def fulfill(self, **kw): self.real.fulfill(**kw)
        def authorize(route):
            r = route.fetch(max_redirects=0)
            loc = r.headers.get('location', '')
            if urllib.parse.urlsplit(loc).hostname == self.APP: return app_page(R(loc, route))
            route.fulfill(response=r)
        ctx.route(lambda u: u.startswith(self.base + '/oauth2/authorize'), authorize)
        return 'none (the external provider signs the user in); app page emulated'
    popup = None
    oauch_extra = {'PKCEDefault': 2}
