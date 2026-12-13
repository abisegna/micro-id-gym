"""Bulwark's IdP proxy monitor (bulwark/monitors/oauth_idp_proxy/monitor_idp.py of secgroup/bulwark-experiments, unchanged,
from MONITORS_SCRATCH/bulwark/src) in front of one authorization server of the IdP-side population, on the affected and the
fixed release. Generic runner: a case module (below) starts the release, and drives the scenarios through a base URL, which
is the monitor (port 10600) or the server itself (--no-monitor). Adaptations are those of bulwark/idp/BULWARK-IDP.md, plus a
per-case token path for pre.py/post.py and the AS authority of the case.

Ports: 10600 monitor, 10601-10619 servers (one per case). Containers msc-idpall-*. Usage:
  MONITORS_SCRATCH=<dir> python3 idp_monitor_all.py [--no-monitor] <case> [<case> ...]
"""
import base64, hashlib, json, os, re, secrets, shutil, subprocess, sys, tempfile, time, urllib.parse
import requests

HERE = os.path.dirname(os.path.abspath(__file__))
SCRATCH = os.environ['MONITORS_SCRATCH']
MON = '--no-monitor' not in sys.argv
PROXY_PORT = 10600
NET, MONGO, PROXY, IMAGE = 'msc-idpall-net', 'msc-idpall-mongo', 'msc-idpall-proxy', 'msc-monitors-bulwark-idp'
NODE = os.path.expanduser('~/.nvm/versions/node/v22.20.0/bin/node')
RUNS = os.path.join(HERE, 'runs', 'bulwark-idp-all' if MON else 'none-idp-all')
SALT = os.urandom(8)


def tag(v): return hashlib.sha256(SALT + v.encode()).hexdigest()[:8]


def red(s, secrets_=()):
    s = str(s)
    for x in secrets_:
        if x: s = s.replace(x, '<secret>')
    s = re.sub(r'\b(code|state|client_secret|access_token|id_token|refresh_token|nonce|code_verifier|code_challenge)(=|%3D)([^&\s"\'<>#]+)',
               lambda m: f'{m.group(1)}=<{m.group(1)}:{tag(m.group(3))}>', s)
    s = re.sub(r'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_.-]+', '<jwt>', s)
    return s


def sh(*a, **kw): return subprocess.run(a, capture_output=True, text=True, **kw)


def infra():
    if sh('docker', 'image', 'inspect', IMAGE).returncode: raise SystemExit('monitor image missing: ' + IMAGE)
    if sh('docker', 'network', 'inspect', NET).returncode: sh('docker', 'network', 'create', NET)
    if not sh('docker', 'ps', '-q', '-f', f'name=^{MONGO}$').stdout.strip():
        sh('docker', 'rm', '-f', MONGO)
        r = sh('docker', 'run', '-d', '--name', MONGO, '--network', NET, '--network-alias', 'mongo-idp', 'mongo:4.4'); assert r.returncode == 0, r.stderr
        time.sleep(6)


def wait_http(url, tries=120):
    for _ in range(tries):
        try: requests.get(url, timeout=2); return True
        except Exception: time.sleep(0.5)
    return False


def monitor_files(work, case, client, secret, as_port, tokenpath, oauthpath):
    """monitor_idp.py unchanged, its configuration for this server, the adapters (pre.py/post.py, token path of the case)."""
    src = os.path.join(SCRATCH, 'bulwark', 'src', 'bulwark', 'monitors', 'oauth_idp_proxy'); sd = os.path.join(work, 'scripts'); os.makedirs(sd)
    shutil.copy(os.path.join(src, 'monitor_idp.py'), sd)
    cfg = open(os.path.join(src, 'monitor_auth_server.config')).read()
    for name, val in (('h', f'host.docker.internal:{as_port}'), ('oauthpath', oauthpath), ('tokenpath', tokenpath), ('appid', client), ('appsecret', secret)):
        cfg, n = re.subn(r'(?m)^' + name + r' = ".*"$', f'{name} = "{val}"', cfg); assert n == 1, name
    assert "json.loads(p)['token']" in cfg; cfg = cfg.replace("json.loads(p)['token']", "json.loads(p)['access_token']")
    cfg += '\nhttps = "http"   # local deployment without TLS\n'
    open(os.path.join(sd, 'monitor_auth_server.config'), 'w').write(cfg)
    for f, dst in (('pre_all.py', 'pre.py'), ('post.py', 'post.py')):
        txt = open(os.path.join(HERE, 'bulwark', 'idp', f)).read()
        txt = txt.replace("TOKENPATH = '/token'", f"TOKENPATH = '{tokenpath}'")
        if os.environ.get('IDPALL_DEBUG'):
            txt = txt.replace("        print('adapter: token request presented", "        print('DBG path', repr(r.path)[:400])\n        print('adapter: token request presented")
        open(os.path.join(sd, dst), 'w').write(txt)
    return sd


def start_monitor(sd, as_port):
    sh('docker', 'exec', MONGO, 'mongo', 'pvmonitor', '--quiet', '--eval', 'db.MIDPAuthCodes.drop()')
    sh('docker', 'rm', '-f', PROXY)
    r = sh('docker', 'run', '-d', '--name', PROXY, '--network', NET, '-p', f'127.0.0.1:{PROXY_PORT}:{PROXY_PORT}', '-v', sd + ':/home/mitmproxy/scripts:ro', IMAGE,
           '-p', str(PROXY_PORT), '--mode', f'reverse:http://host.docker.internal:{as_port}', '--set', 'keep_host_header=true', '--set', 'flow_detail=0',
           '--set', 'confdir=/tmp/mitmproxy-conf', '-s', '/home/mitmproxy/scripts/pre.py', '-s', '/home/mitmproxy/scripts/monitor_idp.py', '-s', '/home/mitmproxy/scripts/post.py')
    assert r.returncode == 0, r.stderr
    assert wait_http(f'http://127.0.0.1:{PROXY_PORT}/', 40) or True   # the root path is not a monitored path; a request suffices
    time.sleep(3)


def stop_monitor():
    o = sh('docker', 'logs', PROXY); out = o.stdout + o.stderr
    sh('docker', 'rm', '-f', PROXY)
    return out


class Run:
    """One run: a log of steps (redacted), the outcome dict, the monitor's output."""
    def __init__(self, base, secrets_):
        self.base = base; self.s = requests.Session(); self.s.trust_env = False; self.log = []; self.secrets = secrets_
    def step(self, what, method, url, **kw):
        try:
            r = self.s.request(method, url, allow_redirects=False, timeout=30, **kw)
            loc = r.headers.get('Location', '')
            self.log.append(f'{what}: {r.status_code}' + (f' Location {red(loc, self.secrets)}' if loc else f' body {red(r.text[:160], self.secrets)!r}'))
            return r
        except Exception as e:
            self.log.append(f'{what}: error {red(repr(e), self.secrets)[:200]}'); return None


# ---------------------------------------------------------------- case: node-oauth2-server, CVE-2026-41213 (I5)
IDP_DOCS = os.path.join(HERE, '..', '..', 'msc-drawer-idp')      # .deps/oauth2-server-<rel>, servers/node_oauth2_server.js
sys.path.insert(0, os.path.join(HERE, '..', '..'))
import msc_test_env as T


class NodeAS:
    PORT = 10601
    CLIENT, REDIRECT = 'msc-idp-client', 'http://localhost:10605/cb'
    OAUTH, TOKEN = '/authorize', '/token'
    def __init__(self, rel, secret): self.rel, self.secret = rel, secret
    def start(self, work):
        sh('lsof', '-ti', f'tcp:{self.PORT}')
        env = dict(os.environ, PORT=str(self.PORT), REDIRECT_URIS=self.REDIRECT, CLIENT_ID=self.CLIENT, CLIENT_SECRET=self.secret,
                   NODE_PATH=os.path.join(IDP_DOCS, '.deps', f'oauth2-server-{self.rel}', 'node_modules'))
        return subprocess.Popen([NODE, 'node_oauth2_server.js'], cwd=os.path.join(IDP_DOCS, 'servers'), env=env,
                                stdout=open(os.path.join(work, 'server.log'), 'w'), stderr=subprocess.STDOUT)
    def base(self): return f'http://127.0.0.1:{self.PORT}'


def settle():
    """Pause between the authorization response and the next request of the Client, on every run (monitored or not).
    The monitor writes the code of a redirect into its table after it has released the response (process_2 of
    monitor_idp.py); a token request that arrives in that gap is refused with 'request match error' (seen in
    node-i5-5.2.1-conforming-1 before this pause was added). A browser takes longer than this to follow a redirect."""
    time.sleep(float(os.environ.get('IDPALL_PAUSE', '2')))


def s256(v):
    import base64
    return base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b'=').decode()


NODE_LONG = 'dBjftJeZ4CVP-mJ92K9XxwKeGF3J1Y0trtWVFVp4UOM'     # 43 characters (RFC 7636, Appendix B)
NODE_SHORT, NODE_WRONG = 'abc', 'xyz'


def node_authorize(run, ctx, verifier, state):
    q = {'response_type': 'code', 'client_id': ctx['client'], 'redirect_uri': ctx['redirect'], 'state': state, 'scope': 'read',
         'code_challenge': s256(verifier), 'code_challenge_method': 'S256'}
    r = run.step('authorization request', 'GET', ctx['base'] + '/authorize?' + urllib.parse.urlencode(q))
    loc = r.headers.get('Location', '') if r is not None else ''
    settle()
    return dict(urllib.parse.parse_qs(urllib.parse.urlsplit(loc).query)).get('code', [None])[0]


def node_token(run, ctx, code, verifier, what):
    r = run.step(what, 'POST', ctx['base'] + '/token', data={'grant_type': 'authorization_code', 'code': code, 'redirect_uri': ctx['redirect'],
                                                           'code_verifier': verifier, 'client_id': ctx['client'], 'client_secret': ctx['secret']})
    if r is None: return 'error'
    return f'{r.status_code} ' + ('access_token' if 'access_token' in r.text else 'no token')


def node_scenarios(run, ctx, sc):
    if sc == 'conforming':
        code = node_authorize(run, ctx, NODE_LONG, 's-c')
        if not code: return {'outcome': 'no code'}
        return {'outcome': 'token ' + node_token(run, ctx, code, NODE_LONG, 'token request (43-character verifier)')}
    if sc == 'attack':
        code = node_authorize(run, ctx, NODE_SHORT, 's-a')
        if not code: return {'outcome': 'no code'}
        a = node_token(run, ctx, code, NODE_WRONG, 'token request, wrong verifier')
        b = node_token(run, ctx, code, NODE_SHORT, 'token request, short correct verifier')
        return {'outcome': f'wrong verifier -> {a}; short correct verifier -> {b}'}
    if sc == 'unissued':
        return {'outcome': 'token ' + node_token(run, ctx, 'never-issued-' + secrets.token_hex(8), NODE_LONG, 'token request, code never issued')}
    raise KeyError(sc)


# ---------------------------------------------------------------- case: Spring Authorization Server, CVE-2026-41008 (I10)
JAVA17 = subprocess.run(['/usr/libexec/java_home', '-v', '17'], capture_output=True, text=True).stdout.strip()
REDIRECT = 'http://localhost:10605/cb'; EVIL = 'http://evil.example/cb'


class SpringAS:
    PORT = 10602
    CLIENT, REDIRECT = 'msc-idp-client', REDIRECT
    OAUTH, TOKEN = '/oauth2/authorize', '/oauth2/token'
    def __init__(self, rel, secret): self.rel, self.secret = rel, secret
    def start(self, work):
        env = dict(os.environ, PORT=str(self.PORT), ISSUER=self.base(), REDIRECT_URIS=REDIRECT, CLIENT_SECRET=self.secret,
                   USER_PASSWORD=os.environ['MSC_TEST_PASSWORD'], JAVA_HOME=JAVA17)
        return subprocess.Popen([os.path.join(JAVA17, 'bin', 'java'), '-jar', 'target/spring-as-0.jar'],
                                cwd=os.path.join(IDP_DOCS, '.deps', 'spring-as', self.rel), env=env,
                                stdout=open(os.path.join(work, 'server.log'), 'w'), stderr=subprocess.STDOUT)
    def base(self): return f'http://127.0.0.1:{self.PORT}'


def spring_scenarios(run, ctx, sc):
    if sc in ('conforming',):
        page = run.s.get(ctx['base'] + '/login', timeout=30).text
        m = re.search(r'name="_csrf"[^>]*value="([^"]+)"', page)
        if not m: return {'outcome': 'no login page'}
        r = run.s.post(ctx['base'] + '/login', data={'username': 'tester', 'password': os.environ['MSC_TEST_PASSWORD'], '_csrf': m.group(1)},
                       allow_redirects=False, timeout=30)
        run.log.append(f'login (outside the protocol): {r.status_code} Location {red(r.headers.get("Location", ""), [ctx["secret"]])}')
        q = {'response_type': 'code', 'client_id': ctx['client'], 'redirect_uri': ctx['redirect'], 'state': 's-c', 'scope': 'openid profile'}
        r = run.step('authorization request', 'GET', ctx['base'] + '/oauth2/authorize?' + urllib.parse.urlencode(q))
        code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(r.headers.get('Location', '')).query)).get('code') if r is not None else None
        if not code: return {'outcome': f'no code ({r.status_code if r is not None else "error"})'}
        settle()
        rt = run.step('token request', 'POST', ctx['base'] + '/oauth2/token', data={'grant_type': 'authorization_code', 'code': code, 'redirect_uri': ctx['redirect']},
                      auth=(ctx['client'], ctx['secret']))
        return {'outcome': f'token {rt.status_code if rt is not None else "error"}' + (' access_token' if rt is not None and 'access_token' in rt.text else '')}
    if sc == 'attack':
        # the advisory's request: invalid request_uri with an unregistered redirect_uri, anonymous browser
        q = {'response_type': 'code', 'client_id': ctx['client'], 'request_uri': 'urn:ietf:params:oauth:request_uri:msc-invalid', 'redirect_uri': EVIL, 'state': 's-a'}
        r = run.step('authorization request of the advisory', 'GET', ctx['base'] + '/oauth2/authorize?' + urllib.parse.urlencode(q))
        loc = r.headers.get('Location', '') if r is not None else ''
        tgt = loc.split('?')[0]
        return {'outcome': f'{r.status_code if r is not None else "error"}' + (f' -> {tgt}' if loc else '') + (' with error' if 'error=' in loc else '')}
    if sc == 'unissued':
        r = run.step('token request, code never issued', 'POST', ctx['base'] + '/oauth2/token',
                     data={'grant_type': 'authorization_code', 'code': 'never-issued-' + secrets.token_hex(8), 'redirect_uri': ctx['redirect']},
                     auth=(ctx['client'], ctx['secret']))
        return {'outcome': f'token {r.status_code if r is not None else "error"}'}
    raise KeyError(sc)


# ---------------------------------------------------------------- case: better-auth OAuth provider, GHSA-p2fr-6hmx-4528 (I11)
BA_API = '/api/auth'
RES_A, RES_B = 'http://localhost:5133/api', 'http://localhost:5134/api'
BA_VERIFIER = 'dBjftJeZ4CVP-mJ92K9XxwKeGF3J1Y0trtWVFVp4UOM'
EMAIL = 'alice@example.test'


class BetterAuthAS:
    PORT = 10603
    CLIENT, REDIRECT = 'msc-idp-client', REDIRECT
    OAUTH, TOKEN = BA_API + '/oauth2/authorize', BA_API + '/oauth2/token'
    def __init__(self, rel, secret): self.rel, self.secret = rel, secret
    def start(self, work):
        d = os.path.join(SCRATCH, 'idpall', f'ba-{self.rel}-{secrets.token_hex(3)}')
        os.makedirs(d, exist_ok=True)
        shutil.copy(os.path.join(IDP_DOCS, 'servers', 'better_auth_as.mjs'), d)
        os.symlink(os.path.join(IDP_DOCS, '.deps', f'better-auth-{self.rel}', 'node_modules'), os.path.join(d, 'node_modules'))
        env = dict(os.environ, PORT=str(self.PORT), REDIRECT_URI=REDIRECT, RESOURCES=f'{RES_A},{RES_B}', CLIENT_ID=self.CLIENT,
                   CLIENT_SECRET=self.secret, TEST_EMAIL=EMAIL, TEST_PASSWORD=os.environ['MSC_TEST_PASSWORD'], AUTH_SECRET=self.secret)
        self.dir = d
        return subprocess.Popen([NODE, 'better_auth_as.mjs'], cwd=d, env=env, stdout=open(os.path.join(work, 'server.log'), 'w'), stderr=subprocess.STDOUT)
    def base(self): return f'http://127.0.0.1:{self.PORT}'


def ba_scenarios(run, ctx, sc):
    origin = {'Origin': f'http://localhost:{BetterAuthAS.PORT}'}
    r = run.step('sign-in of the user (outside the protocol)', 'POST', ctx['base'] + BA_API + '/sign-in/email',
                 json={'email': EMAIL, 'password': os.environ['MSC_TEST_PASSWORD']}, headers=origin)
    if r is None or r.status_code != 200: return {'outcome': 'sign-in failed'}
    ch = base64.urlsafe_b64encode(hashlib.sha256(BA_VERIFIER.encode()).digest()).rstrip(b'=').decode()
    q = {'response_type': 'code', 'client_id': ctx['client'], 'redirect_uri': ctx['redirect'], 'state': 's-' + sc, 'scope': 'profile',
         'code_challenge': ch, 'code_challenge_method': 'S256', 'resource': RES_A}
    r = run.step('authorization request (resource A)', 'GET', ctx['base'] + BA_API + '/oauth2/authorize?' + urllib.parse.urlencode(q))
    code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(r.headers.get('Location', '')).query)).get('code') if r is not None else None
    if not code: return {'outcome': f'no code ({r.status_code if r is not None else "error"})'}
    settle()
    res = RES_A if sc == 'conforming' else RES_B
    t = run.step(f'token request (resource {"A" if res == RES_A else "B"})', 'POST', ctx['base'] + BA_API + '/oauth2/token',
                 data={'grant_type': 'authorization_code', 'code': code, 'redirect_uri': ctx['redirect'], 'code_verifier': BA_VERIFIER, 'resource': res},
                 auth=(ctx['client'], ctx['secret']))
    j = t.json() if t is not None and 'json' in t.headers.get('Content-Type', '') else {}
    aud = None
    if 'access_token' in j:
        try: aud = json.loads(base64.urlsafe_b64decode(j['access_token'].split('.')[1] + '==')).get('aud')
        except Exception: aud = 'not decodable'
    return {'outcome': f'token {t.status_code if t is not None else "error"}' + (f' aud={aud}' if aud else '')}


# ---------------------------------------------------------------- case: Gitea, PKCE S256 (GHSA-m5ch-ppfx-xv3v) and code reuse (GHSA-5v69-g2m3-3hq3)
GITEA_PORT = 10604
GITEA_REDIRECT = 'http://localhost:10605/cb'


class GiteaProc:
    def __init__(self, name): self.name = name
    def terminate(self): sh('docker', 'rm', '-f', '-v', self.name)
    def kill(self): self.terminate()
    def wait(self, t=None): return 0


class GiteaAS:
    """One container per run (SQLite, registration disabled), user msc-idp2 and one confidential OAuth2 application created at
    set-up with the Gitea API (as in idp-bind2/setup_gitea.sh); the client secret is generated by Gitea and is read back."""
    PORT = GITEA_PORT
    REDIRECT = GITEA_REDIRECT
    OAUTH, TOKEN = '/login/oauth/authorize', '/login/oauth/access_token'
    def __init__(self, rel, secret):
        self.rel = rel; self.name = 'msc-idpall-gitea-' + rel.replace('.', '-'); self.pw = secrets.token_urlsafe(18); self.CLIENT = None
    def start(self, work):
        sh('docker', 'rm', '-f', '-v', self.name)
        r = sh('docker', 'run', '-d', '--name', self.name, '-p', f'127.0.0.1:{self.PORT}:3000',
               '-e', 'GITEA__security__INSTALL_LOCK=true', '-e', 'GITEA__service__DISABLE_REGISTRATION=true',
               '-e', f'GITEA__server__ROOT_URL=http://localhost:{self.PORT}/', '-e', 'GITEA__database__DB_TYPE=sqlite3', f'gitea/gitea:{self.rel}')
        assert r.returncode == 0, r.stderr
        return GiteaProc(self.name)
    def base(self): return f'http://127.0.0.1:{self.PORT}'
    def setup(self, work):
        for _ in range(60):
            r = sh('docker', 'exec', '-u', 'git', self.name, 'gitea', 'admin', 'user', 'create', '--username', 'msc-idp2', '--password', self.pw,
                   '--email', 'msc-idp2@example.invalid', '--must-change-password=false')
            if r.returncode == 0 or 'already exists' in (r.stdout + r.stderr): break
            time.sleep(1)
        app = requests.post(self.base() + '/api/v1/user/applications/oauth2', auth=('msc-idp2', self.pw), timeout=30,
                            json={'name': 'msc-rs-app', 'redirect_uris': [self.REDIRECT], 'confidential_client': True})
        assert app.status_code in (200, 201), app.status_code
        j = app.json(); self.CLIENT = j['client_id']
        return j['client_secret']


def pkce_pair():
    v = secrets.token_urlsafe(32)
    return v, base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b'=').decode()


def gitea_code(run, ctx, challenge, state):
    """Login (outside the protocol), authorization request, and the consent form of a new client (as the driver of
    idp-bind2 does). Returns the code or None."""
    page = run.s.get(ctx['base'] + '/user/login', timeout=30).text
    m = re.search(r'name="_csrf" value="([^"]+)"', page)
    if not m: run.log.append('login form not found'); return None
    run.s.post(ctx['base'] + '/user/login', data={'_csrf': m.group(1), 'user_name': 'msc-idp2', 'password': ctx['pw']}, allow_redirects=False, timeout=30)
    q = {'client_id': ctx['client'], 'redirect_uri': ctx['redirect'], 'response_type': 'code', 'state': state,
         'code_challenge': challenge, 'code_challenge_method': 'S256'}
    r = run.step('authorization request', 'GET', ctx['base'] + '/login/oauth/authorize?' + urllib.parse.urlencode(q))
    if r is None: return None
    if r.status_code == 200:
        fields = {}
        for inp in re.findall(r'<input([^>]*)>', r.text):
            n = re.search(r'name="([^"]+)"', inp); v = re.search(r'value="([^"]*)"', inp)
            if n: fields[n.group(1)] = v.group(1) if v else ''
        fields['granted'] = 'true'
        r = run.step('consent form (grant)', 'POST', ctx['base'] + '/login/oauth/grant', data=fields)
        if r is None: return None
    settle()
    loc = r.headers.get('Location', '')
    cm = re.search(r'[?&]code=([^&]+)', loc)
    return urllib.parse.unquote(cm.group(1)) if cm else None


def gitea_token(run, ctx, code, verifier, what):
    if code is None: return 'no code'
    fields = {'grant_type': 'authorization_code', 'code': code, 'redirect_uri': ctx['redirect'], 'client_id': ctx['client'], 'client_secret': ctx['secret']}
    if verifier is not None: fields['code_verifier'] = verifier
    r = run.step(what, 'POST', ctx['base'] + '/login/oauth/access_token', data=fields)
    if r is None: return 'error'
    return f'{r.status_code} ' + ('access_token' if '"access_token"' in r.text else 'no token')


def gitea_pkce_scenarios(run, ctx, sc):
    verifier, challenge = pkce_pair()
    code = gitea_code(run, ctx, challenge, 's-' + sc)
    if code is None: return {'outcome': 'no code (authorization or consent refused)'}
    if sc == 'conforming':
        return {'outcome': 'token ' + gitea_token(run, ctx, code, verifier, 'token request (S256 verifier)')}
    if sc == 'attack':   # advisory: the S256 method is not persisted; the verifier is accepted as plain text (driver: attack-pkce-plain)
        return {'outcome': 'token ' + gitea_token(run, ctx, code, challenge, 'token request (code_verifier = challenge string)')}
    if sc == 'unissued':
        return {'outcome': 'token ' + gitea_token(run, ctx, 'never-issued-' + secrets.token_hex(8), verifier, 'token request, code never issued')}
    raise KeyError(sc)


def gitea_reuse_scenarios(run, ctx, sc):
    verifier, challenge = pkce_pair()
    code = gitea_code(run, ctx, challenge, 's-' + sc)
    if code is None: return {'outcome': 'no code (authorization or consent refused)'}
    a = gitea_token(run, ctx, code, verifier, 'token request')
    if sc == 'conforming': return {'outcome': 'token ' + a}
    if sc == 'attack':   # advisory: the code is not single-use; a second token request with the same code
        b = gitea_token(run, ctx, code, verifier, 'token request again, same code')
        return {'outcome': f'first {a}; second {b}'}
    raise KeyError(sc)


# ---------------------------------------------------------------- driver
CASES = {
    'node-i5': dict(make=NodeAS, releases=['5.2.1', '5.3.0'], client='msc-idp-client', scen=node_scenarios,
                    scenarios=['conforming', 'attack', 'unissued'], cid='CVE-2026-41213 (I5)'),
    'spring-i10': dict(make=SpringAS, releases=['1.5.7', '1.5.8'], client='msc-idp-client', scen=spring_scenarios,
                       scenarios=['conforming', 'attack', 'unissued'], cid='CVE-2026-41008 (I10)'),
    'betterauth-i11': dict(make=BetterAuthAS, releases=['1.6.11', '1.7.0'], client='msc-idp-client', scen=ba_scenarios,
                           scenarios=['conforming', 'attack'], cid='GHSA-p2fr-6hmx-4528 (I11)'),
    'gitea-26247': dict(make=GiteaAS, releases=['1.25.4', '1.25.5'], client=None, scen=gitea_pkce_scenarios,
                        scenarios=['conforming', 'attack', 'unissued'], cid='GHSA-m5ch-ppfx-xv3v / CVE-2026-26247 (PKCE S256)'),
    'gitea-26232': dict(make=GiteaAS, releases=['1.25.4', '1.25.5'], client=None, scen=gitea_reuse_scenarios,
                        scenarios=['conforming', 'attack'], cid='GHSA-5v69-g2m3-3hq3 / CVE-2026-26232 (code reuse)'),
}


def one(case, rel, sc):
    c = CASES[case]; tool = 'bulwark-idp-all' if MON else 'none-idp-all'
    rid = f'{case}-{rel}-{sc}'; k = 1
    while os.path.exists(os.path.join(RUNS, f'{rid}-{k}')): k += 1
    d = os.path.join(RUNS, f'{rid}-{k}'); os.makedirs(d)
    work = tempfile.mkdtemp(prefix=rid + '-', dir=os.path.join(SCRATCH, 'idpall'))
    secret = T.secret() if os.environ.get('MSC_TEST_SECRET') else secrets.token_urlsafe(24)
    AS = c['make'](rel, secret)
    srv = AS.start(work)
    assert wait_http(AS.base() + '/', 60), 'server did not start'
    if hasattr(AS, 'setup'):                      # products that create their client (and its secret) themselves
        secret = AS.setup(work)
    ctx = dict(client=AS.CLIENT, secret=secret, redirect=AS.REDIRECT, pw=getattr(AS, 'pw', None))
    if MON:
        sd = monitor_files(work, case, AS.CLIENT, secret, AS.PORT, AS.TOKEN, AS.OAUTH)
        start_monitor(sd, AS.PORT)
        ctx['base'] = f'http://127.0.0.1:{PROXY_PORT}'
    else:
        ctx['base'] = AS.base()
    run = Run(ctx['base'], [secret])
    res = c['scen'](run, ctx, sc)
    time.sleep(2)
    mlog = ''; table = []
    if MON:
        o = sh('docker', 'exec', MONGO, 'mongo', 'pvmonitor', '--quiet', '--eval',
               'db.MIDPAuthCodes.find().forEach(function(d){print(JSON.stringify([d.col_1, d.col_2, d.col_3, "code=" + d.col_4]))})')
        table = [red(l, [secret]) for l in o.stdout.splitlines() if l.startswith('[')]
        mlog = red(stop_monitor(), [secret])
        open(os.path.join(d, 'monitor.log'), 'w').write(mlog)
    srv.terminate()
    try: srv.wait(10)
    except Exception: srv.kill()
    run_json = dict(run=f'{tool}/{rid}-{k}', case=case, cid=c['cid'], release=rel, scenario=sc, outcome=res.get('outcome'),
                    monitor_blocked=[l for l in mlog.splitlines() if 'Wait timeout' in l or 'answered by the monitor' in l],
                    monitor_match_errors=mlog.count('Match failed'), monitor_exceptions=mlog.count('Traceback'),
                    monitor_table_rows=len(table))
    open(os.path.join(d, 'flow.log'), 'w').write('\n'.join(run.log) + '\n')
    open(os.path.join(d, 'monitor_table.txt'), 'w').write('\n'.join(table) + '\n')
    json.dump(run_json, open(os.path.join(d, 'run.json'), 'w'), indent=1)
    shutil.rmtree(work, ignore_errors=True)
    return run_json


if __name__ == '__main__':
    os.makedirs(RUNS, exist_ok=True); os.makedirs(os.path.join(SCRATCH, 'idpall'), exist_ok=True)
    if MON: infra()
    reps = int(os.environ.get('REPS', '3'))
    for case in [a for a in sys.argv[1:] if not a.startswith('--')]:
        c = CASES[case]
        for rel in (os.environ.get('RELEASES', '').split() or c['releases']):
            for sc in (os.environ.get('SCENARIOS', '').split() or c['scenarios']):
                for _ in range(reps if sc == 'conforming' else (2 if sc == 'attack' else 1)):
                    print(json.dumps(one(case, rel, sc)), flush=True)
