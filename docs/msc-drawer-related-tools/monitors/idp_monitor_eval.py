"""Bulwark's generated IdP proxy monitor (bulwark/monitors/oauth_idp_proxy/monitor_idp.py of secgroup/bulwark-experiments,
unchanged) in front of the Authlib authorization server of the IdP-side cases (../../msc-drawer-idp: I8 CVE-2026-44681,
I9 CVE-2026-41479, I15 CVE-2026-114619), affected and fixed release. Deployment as in Bulwark's case study: mitmproxy
5.0.1 in reverse mode with the monitor as a script and MongoDB for its table (bulwark/idp/Dockerfile). Adaptations:
bulwark/idp/BULWARK-IDP.md (configuration for this server; pre.py/post.py for the form of the token request).

Scenarios (a scripted browser and Client, as in the IdP-side study):
  conforming  logged-in code flow of the registered client, then the token request of the Client
  attack      the authorization request of the advisory (authlib_as_eval.CASES)
  unissued    not a CVE: a token request with a code the server never issued (shows that the monitor is enforcing)
With --no-monitor the same requests go to the server directly.

Ports: 9170 monitor, 9171 server. Usage: MONITORS_SCRATCH=<dir> python3 idp_monitor_eval.py [--no-monitor] [case ...]"""
import hashlib, json, os, re, secrets, shutil, subprocess, sys, tempfile, time, urllib.parse
import requests
HERE = os.path.dirname(os.path.abspath(__file__)); DOCS = os.path.dirname(os.path.dirname(HERE)); IDP = os.path.join(DOCS, 'msc-drawer-idp')
SCRATCH = os.environ['MONITORS_SCRATCH']; MON = '--no-monitor' not in sys.argv
PROXY_PORT, AS_PORT = 9170, 9171
PUB = f'http://localhost:{PROXY_PORT if MON else AS_PORT}'
REDIRECT = 'http://localhost:9172/cb'; EVIL = 'http://evil.example/cb'
NET, MONGO, PROXY, IMAGE = 'msc-monitors-net', 'msc-monitors-mongo', 'msc-monitors-idp-proxy', 'msc-monitors-bulwark-idp'
CASES = {
    'authlib-as-44681': {'releases': ['1.6.11', '1.6.12'], 'client': 'msc-idp-client',
                         'attack': {'response_type': 'id_token', 'scope': 'profile', 'nonce': 'n1', 'redirect_uri': EVIL}},
    'authlib-as-41479': {'releases': ['1.6.9', '1.6.10'], 'client': 'msc-idp-client',
                         'attack': {'response_type': 'foo', 'scope': 'openid', 'redirect_uri': EVIL}},
    'authlib-as-114619': {'releases': ['1.8.0', '1.9.0'], 'client': 'msc-idp-restricted', 'login': True,
                          'attack': {'response_type': 'id_token', 'scope': 'openid profile', 'nonce': 'n1', 'redirect_uri': REDIRECT}},
}
SALT = os.urandom(8)
def tag(v): return hashlib.sha256(SALT + v.encode()).hexdigest()[:8]
def red(s, secret=None):
    s = str(s)
    if secret: s = s.replace(secret, '<client-secret>')
    s = re.sub(r'\b(code|state|client_secret|access_token|id_token|refresh_token|nonce)(=|%3D)([^&\s"\'<>#]+)', lambda m: f'{m.group(1)}=<{m.group(1)}:{tag(m.group(3))}>', s)
    s = re.sub(r'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_.-]+', '<jwt>', s)
    return s


def sh(*a, **kw): return subprocess.run(a, capture_output=True, text=True, **kw)


def infra():
    if sh('docker', 'image', 'inspect', IMAGE).returncode: assert sh('docker', 'build', '-t', IMAGE, os.path.join(HERE, 'bulwark', 'idp')).returncode == 0
    if sh('docker', 'network', 'inspect', NET).returncode: sh('docker', 'network', 'create', NET)
    if not sh('docker', 'ps', '-q', '-f', f'name=^{MONGO}$').stdout.strip():
        sh('docker', 'rm', '-f', MONGO); r = sh('docker', 'run', '-d', '--name', MONGO, '--network', NET, '--network-alias', 'mongo-idp', 'mongo:4.4'); assert r.returncode == 0, r.stderr
        time.sleep(6)


def monitor(work, client, secret):
    """The monitor's files: monitor_idp.py unchanged, its configuration for this server, the two adapters."""
    src = os.path.join(SCRATCH, 'bulwark', 'src', 'bulwark', 'monitors', 'oauth_idp_proxy'); sd = os.path.join(work, 'scripts'); os.makedirs(sd)
    shutil.copy(os.path.join(src, 'monitor_idp.py'), sd)
    cfg = open(os.path.join(src, 'monitor_auth_server.config')).read()
    # h: the authority the monitor computes in reverse mode (mitmproxy 5 pretty_url: the upstream server, as in Bulwark's
    # deployment, where the proxy's upstream is https://auth-server.com and h = "auth-server.com")
    for name, val in (('h', f'host.docker.internal:{AS_PORT}'), ('oauthpath', '/authorize'), ('tokenpath', '/token'), ('appid', client), ('appsecret', secret)):
        cfg, n = re.subn(r'(?m)^' + name + r' = ".*"$', f'{name} = "{val}"', cfg); assert n == 1, name
    assert "json.loads(p)['token']" in cfg; cfg = cfg.replace("json.loads(p)['token']", "json.loads(p)['access_token']")
    cfg += '\nhttps = "http"   # local deployment without TLS\n'
    open(os.path.join(sd, 'monitor_auth_server.config'), 'w').write(cfg)
    for f in ('pre.py', 'post.py'): shutil.copy(os.path.join(HERE, 'bulwark', 'idp', f), sd)
    sh('docker', 'exec', MONGO, 'mongo', 'pvmonitor', '--quiet', '--eval', 'db.MIDPAuthCodes.drop()')
    sh('docker', 'rm', '-f', PROXY)
    r = sh('docker', 'run', '-d', '--name', PROXY, '--network', NET, '-p', f'127.0.0.1:{PROXY_PORT}:{PROXY_PORT}', '-v', sd + ':/home/mitmproxy/scripts:ro', IMAGE,
           '-p', str(PROXY_PORT), '--mode', f'reverse:http://host.docker.internal:{AS_PORT}', '--set', 'keep_host_header=true', '--set', 'flow_detail=0', '--set', 'confdir=/tmp/mitmproxy-conf',
           '-s', '/home/mitmproxy/scripts/pre.py', '-s', '/home/mitmproxy/scripts/monitor_idp.py', '-s', '/home/mitmproxy/scripts/post.py')
    assert r.returncode == 0, r.stderr
    for _ in range(40):
        try: requests.get(PUB + '/', timeout=2); return
        except Exception: time.sleep(0.5)


def one(case, rel, sc):
    c = CASES[case]; tool = 'bulwark-idp' if MON else 'none-idp'; rid = f'{case}-{rel}-{sc}'; k = 1
    while os.path.exists(os.path.join(HERE, 'runs', tool, f'{rid}-{k}')): k += 1
    d = os.path.join(HERE, 'runs', tool, f'{rid}-{k}'); os.makedirs(d)
    work = tempfile.mkdtemp(prefix=rid + '-', dir=os.path.join(SCRATCH, 'work')); secret = secrets.token_urlsafe(24)
    assert not sh('lsof', '-ti', f'tcp:{AS_PORT}', '-sTCP:LISTEN').stdout.strip()
    # AUTHLIB_INSECURE_TRANSPORT: the monitor rewrites the request URL, and with it the Host header, to the upstream name
    # (host.docker.internal), for which Authlib would demand https; set with and without the monitor
    env = dict(os.environ, PORT=str(AS_PORT), ISSUER=PUB, REDIRECT_URIS=REDIRECT, CLIENT_SECRET=secret, AUTHLIB_INSECURE_TRANSPORT='1')
    srv = subprocess.Popen([os.path.join(IDP, f'.venv-authlib-as-{rel}', 'bin', 'python'), 'authlib_as.py'], cwd=os.path.join(IDP, 'servers'), env=env,
                           stdout=open(os.path.join(work, 'server.log'), 'w'), stderr=subprocess.STDOUT)
    for _ in range(60):
        try: requests.get(f'http://127.0.0.1:{AS_PORT}/', timeout=2); break
        except Exception: time.sleep(0.5)
    if MON: monitor(work, c['client'], secret)
    log = []; s = requests.Session(); s.trust_env = False
    def step(what, method, url, **kw):
        try:
            r = s.request(method, url, allow_redirects=False, timeout=30, **kw)
            loc = r.headers.get('Location', '')
            log.append(f'{what}: {r.status_code}' + (f' Location {red(loc, secret)}' if loc else f' body {red(r.text[:120], secret)!r}')); return r
        except Exception as e:
            log.append(f'{what}: error {red(repr(e), secret)[:200]}'); return None
    token = lambda code: step('token request', 'POST', PUB + '/token', data={'grant_type': 'authorization_code', 'code': code, 'redirect_uri': REDIRECT,
                                                                             'client_id': c['client'], 'client_secret': secret})
    res = {}
    if sc == 'conforming' or (sc == 'attack' and c.get('login')): step('login at the server (outside the protocol)', 'GET', PUB + '/login')
    if sc == 'conforming':
        q = {'response_type': 'code', 'client_id': c['client'], 'redirect_uri': REDIRECT, 'state': 's-' + secrets.token_hex(6),
             'scope': 'profile' if c['client'] == 'msc-idp-restricted' else 'openid profile'}
        r = step('authorization request', 'GET', PUB + '/authorize?' + urllib.parse.urlencode(q))
        code = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(r.headers.get('Location', '')).query)).get('code') if r is not None else None
        res['authorization'] = r.status_code if r is not None else None
        if code:
            t = token(code); res['token'] = t.status_code if t is not None else None
            res['token_issued'] = bool(t is not None and t.status_code == 200 and 'access_token' in t.text)
    elif sc == 'attack':
        q = dict(c['attack'], client_id=c['client'], state='s-' + secrets.token_hex(6))
        r = step('authorization request of the advisory', 'GET', PUB + '/authorize?' + urllib.parse.urlencode(q))
        loc = r.headers.get('Location', '') if r is not None else ''
        res['authorization'] = r.status_code if r is not None else None
        res['outcome'] = (f'{r.status_code}' if r is not None else 'error') + (f' -> {loc.split("?")[0].split("#")[0]}' if loc else '') + \
            (' with id_token' if 'id_token=' in loc else '') + (' with code' if 'code=' in loc else '') + (' with error' if 'error=' in loc else '')
    elif sc == 'unissued':
        t = token('never-issued-' + secrets.token_hex(8)); res['token'] = t.status_code if t is not None else None
    time.sleep(2.5)
    mlog = ''
    if MON:
        o = sh('docker', 'exec', MONGO, 'mongo', 'pvmonitor', '--quiet', '--eval', 'db.MIDPAuthCodes.find().forEach(function(d){print(JSON.stringify([d.col_1, d.col_2, d.col_3, "code=" + d.col_4]))})')
        res['monitor_table'] = [red(l, secret) for l in o.stdout.splitlines() if l.startswith('[')]
        o = sh('docker', 'logs', PROXY); mlog = red(o.stdout + o.stderr, secret); sh('docker', 'rm', '-f', PROXY)
        open(os.path.join(d, 'monitor.log'), 'w').write(mlog)
    srv.terminate(); srv.wait(10)
    if os.environ.get('KEEP_SERVER_LOG'): shutil.copy(os.path.join(work, 'server.log'), os.path.join(SCRATCH, 'dbg', f'server-{rid}-{k}.log'))
    res.update(run=f'{tool}/{rid}-{k}', case=case, release=rel, scenario=sc,
               monitor_blocked=[l for l in mlog.splitlines() if 'Wait timeout' in l or 'answered by the monitor' in l],
               monitor_exceptions=mlog.count('Traceback'))
    open(os.path.join(d, 'flow.log'), 'w').write('\n'.join(log) + '\n'); json.dump(res, open(os.path.join(d, 'run.json'), 'w'), indent=1)
    shutil.rmtree(work, ignore_errors=True); return res


if __name__ == '__main__':
    os.makedirs(os.path.join(SCRATCH, 'work'), exist_ok=True)
    if MON: infra()
    only = os.environ.get('SCENARIOS', 'conforming attack unissued').split()
    for case in ([a for a in sys.argv[1:] if not a.startswith('--')] or list(CASES)):
        for rel in (os.environ.get('RELEASES', '').split() or CASES[case]['releases']):
            for sc in only:
                for _ in range(int(os.environ.get('REPS', '3')) if sc == 'conforming' else 1):
                    print(json.dumps(one(case, rel, sc)), flush=True)
