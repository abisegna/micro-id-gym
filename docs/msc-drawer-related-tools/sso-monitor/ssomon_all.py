"""SSO-Monitor (RUB-NDS, upstream commit in UPSTREAM-COMMIT) on the affected and the fixed release of further Client
advisories (RESULTS-all.md). Same procedure as ssomon_eval.py: the worker image built from the unmodified upstream tree
at the pinned commit, the KEYCLOAK.diff adaptation (IdP rule and auto-consent for Keycloak), one worker container per
analyser with the options of upstream's docker-compose.yml, and socat sidecars that give the worker the URLs of the
deployment. Differences, all forced by the rule "host ports 10500-10599 only":
  - Keycloak 26.4.0 in its own container on host port 10500 (realm msc-study imported from the conformance realm file);
    the adaptation files are the ones of ssomon_eval.py with the IdP port changed to 10500 (SSOMON_DIR/adapt-10500).
  - front site (front.py) on host port 10501.
  - the Client's own port is 5050, as in the Clients' code and in their redirect URIs. It is published on host port
    10520; inside the worker's network namespace a socat forwards the browser's localhost:5050 to 10520.
Nothing in the project is overwritten: each call writes SSOMON_DIR/runs/<case>-<release>/attempt-<n>/ (raw, not
redacted; the redacted copies are made by compare_all.py). Test values are read from the conformance .env file.
Environment: SSOMON_DIR (repo/ = upstream clone at UPSTREAM-COMMIT, adapt-10500/, runs/), BA_MODULES not needed.
Usage: ssomon_all.py CASE [RELEASE ...]"""
import json, os, secrets, subprocess, sys, time, urllib.error, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
DOCS = os.environ.get('MSC_DOCS') or os.path.abspath(os.path.join(HERE, '..', '..'))
D = os.environ['SSOMON_DIR']; REPO = os.path.join(D, 'repo'); ADAPT = os.path.join(D, 'adapt-10500'); RUNS = os.path.join(D, 'runs')
UNSEEN = os.path.join(DOCS, 'msc-drawer-unseen'); KNOWN = os.path.join(DOCS, 'msc-drawer-known-cves'); CONF = os.path.join(DOCS, 'msc-drawer-conformance-keycloak')
ENVF = dict(l.strip().split('=', 1) for l in open(os.path.join(CONF, '.env')) if '=' in l and not l.startswith('#'))
KC_ADMIN, KC_ADMIN_PW, CLIENT_SECRET = ENVF['KC_ADMIN'], ENVF['KC_ADMIN_PASSWORD'], ENVF['RP_CLIENT_SECRET']
USER, PW = ENVF['TEST_USER'], ENVF['TEST_USER_PASSWORD']
IDP, FRONT, CLIENT_HOST = 10500, 10501, 10520
BASE = 'http://localhost:5050'                                   # the Client's URL as the browser and the redirect URIs see it
ISSUER = f'http://localhost:{IDP}/realms/msc-study'; DISCOVERY = ISSUER + '/.well-known/openid-configuration'
IMAGE = 'ssomon-worker:57ae698'; KC_IMAGE = 'quay.io/keycloak/keycloak:26.4.0'
KC, WNET, CNET, APP = 'ssomon-all-kc', 'ssomon-all-wnet', 'ssomon-all-cnet', 'ssomon-all-app'
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))   # no proxy for the local deployment
ANALYSES = ['landscape_analysis', 'login_trace_analysis', 'wildcard_receiver_analysis', 'privacy_analysis']


def kc_call(method, path, body=None, token=None, form=False):
    data = None if body is None else (urllib.parse.urlencode(body).encode() if form else json.dumps(body).encode())
    req = urllib.request.Request(f'http://localhost:{IDP}' + path, data=data, method=method)
    req.add_header('Content-Type', 'application/x-www-form-urlencoded' if form else 'application/json')
    if token: req.add_header('Authorization', 'Bearer ' + token)
    try:
        with OPENER.open(req, timeout=30) as r:
            raw = r.read(); return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        return e.code, None


def admin():
    _, t = kc_call('POST', '/realms/master/protocol/openid-connect/token',
                   {'grant_type': 'password', 'client_id': 'admin-cli', 'username': KC_ADMIN, 'password': KC_ADMIN_PW}, form=True)
    return t['access_token']


def wait_for(fn, timeout):
    end = time.time() + timeout
    while time.time() < end:
        try:
            if fn(): return True
        except Exception:
            pass
        time.sleep(1)
    return False


def http_up(url):
    try:
        OPENER.open(url, timeout=5).read(); return True
    except urllib.error.HTTPError:
        return True                                       # any HTTP answer means the server is up


def start_kc():
    subprocess.run(['docker', 'rm', '-f', KC], capture_output=True)
    r = subprocess.run(['docker', 'run', '-d', '--name', KC, '-p', f'127.0.0.1:{IDP}:8080',
                        '-e', f'KC_BOOTSTRAP_ADMIN_USERNAME={KC_ADMIN}', '-e', f'KC_BOOTSTRAP_ADMIN_PASSWORD={KC_ADMIN_PW}',
                        '-e', f'KC_HOSTNAME=http://localhost:{IDP}',
                        '-v', os.path.join(CONF, 'realm', 'msc-study-realm.json') + ':/opt/keycloak/data/import/msc-study-realm.json:ro',
                        KC_IMAGE, 'start-dev', '--import-realm', '--http-port=8080'], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert wait_for(lambda: http_up(DISCOVERY), 300), 'Keycloak did not start on port %d' % IDP


def ensure_client(cid, paths, tok):
    """A confidential Client of the realm (the secret of the conformance .env) with the redirect URIs BASE + path."""
    uris = [BASE + p for p in paths]
    c = {'clientId': cid, 'name': cid, 'enabled': True, 'protocol': 'openid-connect', 'standardFlowEnabled': True,
         'implicitFlowEnabled': False, 'directAccessGrantsEnabled': False, 'serviceAccountsEnabled': False, 'publicClient': False,
         'secret': CLIENT_SECRET, 'redirectUris': uris, 'webOrigins': [BASE], 'rootUrl': BASE}
    st, _ = kc_call('POST', '/admin/realms/msc-study/clients', c, tok)
    if st == 409:
        _, found = kc_call('GET', f'/admin/realms/msc-study/clients?clientId={cid}', token=tok)
        c['id'] = found[0]['id']; kc_call('PUT', f"/admin/realms/msc-study/clients/{c['id']}", c, tok)
    elif st != 201:
        raise RuntimeError(f'client {cid}: HTTP {st}')


def nonce_mapper(tok, cid):
    """Authlib GHSA-c5mf-xmp2-59rc needs an ID Token with nonce_supported=false (same mapper as authlib_nonce_eval.py)."""
    _, found = kc_call('GET', f'/admin/realms/msc-study/clients?clientId={cid}', token=tok)
    base = f'/admin/realms/msc-study/clients/{found[0]["id"]}/protocol-mappers/models'
    _, ms = kc_call('GET', base, token=tok)
    if not any(m['name'] == 'nonce_supported' for m in ms):
        kc_call('POST', base, {'name': 'nonce_supported', 'protocol': 'openid-connect', 'protocolMapper': 'oidc-hardcoded-claim-mapper',
                               'config': {'claim.name': 'nonce_supported', 'claim.value': 'false', 'jsonType.label': 'boolean',
                                          'id.token.claim': 'true', 'access.token.claim': 'false', 'userinfo.token.claim': 'false'}}, tok)


def worker_net():
    """Worker sidecar (dual-stack listeners: localhost resolves to ::1 first, a v4-only listener refused it): its localhost:10500 is Keycloak, localhost:10501 the front site, localhost:5050 the Client (host 10520)."""
    subprocess.run(['docker', 'rm', '-f', WNET], capture_output=True)
    subprocess.run(['docker', 'run', '-d', '--name', WNET, '--add-host', 'host.docker.internal:host-gateway', '--entrypoint', 'sh', 'alpine/socat', '-c',
                    f'socat TCP6-LISTEN:{IDP},fork,reuseaddr,ipv6only=0 TCP:host.docker.internal:{IDP} & '
                    f'socat TCP6-LISTEN:{FRONT},fork,reuseaddr,ipv6only=0 TCP:host.docker.internal:{FRONT} & '
                    f'socat TCP6-LISTEN:5050,fork,reuseaddr,ipv6only=0 TCP:host.docker.internal:{CLIENT_HOST} & wait'],
                   check=True, capture_output=True)


def host_proc(argv, cwd, env, d):
    e = dict(os.environ, **env)
    for k in ('HTTP_PROXY', 'http_proxy', 'HTTPS_PROXY', 'https_proxy'): e.pop(k, None)
    return subprocess.Popen(argv, cwd=cwd, env=e, stdout=open(os.path.join(d, 'client.out'), 'w'), stderr=subprocess.STDOUT)


class DockerClient:
    """The Client runs in a container sharing the network namespace of CNET; CNET forwards localhost:10500 to Keycloak and
    publishes the Client's port 5050 on host port 10520."""
    def __init__(self, image, cmd, mount, env, d):
        subprocess.run(['docker', 'rm', '-f', APP, CNET], capture_output=True)
        subprocess.run(['docker', 'run', '-d', '--name', CNET, '--add-host', 'host.docker.internal:host-gateway', '-p', f'127.0.0.1:{CLIENT_HOST}:5050',
                        '--entrypoint', 'sh', 'alpine/socat', '-c', f'socat TCP6-LISTEN:{IDP},fork,reuseaddr,ipv6only=0 TCP:host.docker.internal:{IDP}'],
                       check=True, capture_output=True)
        a = ['docker', 'run', '-d', '--name', APP, '--network', 'container:' + CNET, '-v', mount + ':/app', '-w', '/app']
        for k, v in env.items(): a += ['-e', f'{k}={v}']
        r = subprocess.run(a + [image] + cmd, capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        self.d = d

    def terminate(self):
        subprocess.run(['docker', 'logs', APP], stdout=open(os.path.join(self.d, 'client.out'), 'w'), stderr=subprocess.STDOUT)
        subprocess.run(['docker', 'rm', '-f', APP, CNET], capture_output=True)


class Proc:
    def __init__(self, p): self.p = p
    def terminate(self):
        self.p.terminate()
        try: self.p.wait(timeout=10)
        except Exception: self.p.kill()


# ---- Client deployments (the Clients of the existing harnesses, their release directories, their configuration) ----
def authlib(venvs):
    def start(rel, d, cid):
        py = os.path.join(UNSEEN, venvs[rel], 'bin', 'python')
        return Proc(host_proc([py, '-m', 'uvicorn', 'authlib_starlette_client:app', '--host', '127.0.0.1', '--port', str(CLIENT_HOST)],
                              os.path.join(UNSEEN, 'clients'),
                              dict(OIDC_DISCOVERY=DISCOVERY, CLIENT_ID=cid, CLIENT_SECRET=CLIENT_SECRET, REDIRECT_URI=BASE + '/cb',
                                   MSC_SHOW_USER='1', DB=os.path.join(d, 'users.db')), d))
    return start


def social(rel, d, cid):
    proj = os.path.join(KNOWN, 'clients', 'social_auth_django')
    py = os.path.join(KNOWN, {'6.1.1': '.venv-socialauth-611', '6.2.0': '.venv-socialauth-620'}[rel], 'bin', 'python')
    env = dict(OIDC_ENDPOINT=ISSUER, CLIENT_ID=cid, CLIENT_SECRET=CLIENT_SECRET, SECRET_KEY=secrets.token_hex(32),
               DJANGO_DB=os.path.join(d, 'db.sqlite3'))
    r = subprocess.run([py, 'manage.py', 'migrate', '-v', '0'], cwd=proj, env=dict(os.environ, **env), capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return Proc(host_proc([py, 'manage.py', 'runserver', '127.0.0.1:%d' % CLIENT_HOST, '--noreload'], proj, env, d))


def roadiz(rel, d, cid):
    return DockerClient('php:8.3-cli', ['php', '-S', '0.0.0.0:5050', 'index.php'], os.path.join(UNSEEN, 'clients', 'roadiz', rel),
                        dict(ISSUER=ISSUER, CLIENT_ID=cid, CLIENT_SECRET=CLIENT_SECRET), d)


def feathers(rel, d, cid):
    return DockerClient('node:24-bookworm', ['node', 'app.js'], os.path.join(UNSEEN, 'clients', 'feathers', rel),
                        dict(CLIENT_ID=cid, CLIENT_SECRET=CLIENT_SECRET, JWT_SECRET=secrets.token_hex(16),
                             FEATHERS_AUTHORIZE_URL=ISSUER + '/protocol/openid-connect/auth',
                             FEATHERS_ACCESS_URL=ISSUER + '/protocol/openid-connect/token',
                             FEATHERS_PROFILE_URL=ISSUER + '/protocol/openid-connect/userinfo', MSC_SHOW_USER='1'), d)


def nextauth(rel, d, cid):
    return DockerClient('node:24-bookworm', ['npx', 'next', 'start', '-p', '5050'], os.path.join(UNSEEN, 'clients', 'nextauth', rel),
                        dict(CLIENT_SECRET=CLIENT_SECRET, NEXTAUTH_SECRET=secrets.token_hex(16), NEXTAUTH_URL=BASE,
                             KC_A_ISSUER=ISSUER, KC_B_ISSUER=ISSUER, NEXT_TELEMETRY_DISABLED='1'), d)


CASES = {
    # GHSA-jj8c-mmj3-mmgv: Authlib 1.6.10 (affected) / 1.6.11 (fixed), state cache
    'authlib-cache': dict(releases=['1.6.10', '1.6.11'], clients=[('msc-ssomon-authlib-cache', ['/cb'])],
                          start=authlib({'1.6.10': '.venv-authlib-1610', '1.6.11': '.venv-authlib-1611'}), front='/login', mapper=None),
    # GHSA-c5mf-xmp2-59rc: Authlib 1.8.0 (affected) / 1.9.0 (fixed), nonce
    'authlib-nonce': dict(releases=['1.8.0', '1.9.0'], clients=[('msc-ssomon-authlib-nonce', ['/cb'])],
                          start=authlib({'1.8.0': '.venv-authlib-180', '1.9.0': '.venv-authlib-190'}), front='/login', mapper=nonce_mapper),
    # CVE-2026-115910 / GHSA-h2r5-x5m7-3935: social-auth-core 6.1.1 (affected) / 6.2.0 (fixed), nonce
    'social-auth': dict(releases=['6.1.1', '6.2.0'], clients=[('msc-ssomon-social', ['/complete/oidc-kc/'])],
                        start=social, front='/begin/oidc-kc/', mapper=None),
    # roadiz 2.7.17 / 2.7.18 (the pair of the existing related-tool runs), GHSA-3gx8-q682-38mx
    'roadiz': dict(releases=['2.7.17', '2.7.18'], clients=[('msc-ssomon-roadiz', ['/callback'])],
                   start=roadiz, front='/login', mapper=None),
    # feathers 5.0.41 / 5.0.42, GHSA-wg9x-qfgw-pxhj
    'feathers': dict(releases=['5.0.41', '5.0.42'], clients=[('msc-ssomon-feathers', ['/oauth/keycloak/callback'])],
                     start=feathers, front='/oauth/keycloak', mapper=None),
    # next-auth (Auth.js) 4.24.14 (affected) / 4.24.15 (fixed), GHSA-x445-f3h2-j279; two providers as in the harness
    'nextauth': dict(releases=['4.24.14', '4.24.15'],
                     clients=[('msc-unseen-nextauth-a', ['/api/auth/callback/kc-a']), ('msc-unseen-nextauth-b', ['/api/auth/callback/kc-b'])],
                     start=nextauth, front='/api/auth/signin/kc-a', mapper=None),
}


def landscape_config():
    c = json.load(open(os.path.join(REPO, 'worker', 'tests', 'landscape_analysis_default.json')))
    c['idp_config']['idp_scope'] = ['KEYCLOAK'] + c['idp_config']['idp_scope']     # the only change to upstream's default configuration
    return c


def worker(analysis, domain, cfg, out):
    """One analyser in a new worker container (options of upstream's docker-compose.yml: init, ipc host, seccomp profile, tmpfs)."""
    os.makedirs(out, exist_ok=True); cf = os.path.join(out, 'config.in.json'); json.dump(cfg, open(cf, 'w'), indent=1)
    cmd = ['docker', 'run', '--rm', '--init', '--ipc=host', '--security-opt', 'seccomp=' + os.path.join(REPO, 'worker', 'seccomp_profile.json'),
           '--network', 'container:' + WNET, '--tmpfs', '/tmpfs', '-e', 'TMP_PATH=/tmpfs',
           '-v', os.path.join(ADAPT, 'idp_rules.py') + ':/app/config/idp_rules.py:ro',
           '-v', os.path.join(ADAPT, 'auto_consent.py') + ':/app/modules/helper/auto_consent.py:ro',
           '-v', os.path.join(ADAPT, 'keycloak-logos') + ':/app/config/idp_patterns/100x100/keycloak:ro', '-v', out + ':/out', IMAGE,
           'xvfb-run', '-a', 'python', 'cli.py', '--out', '/out', analysis, '--domain', domain, '--config', '/out/config.in.json']
    t = time.time()
    try:
        r = subprocess.run(cmd, stdout=open(os.path.join(out, 'worker.log'), 'w'), stderr=subprocess.STDOUT,
                           timeout=int(os.environ.get('SSOMON_TIMEOUT', '3600'))); rc = r.returncode
    except subprocess.TimeoutExpired:
        rc = 'timeout'
    json.dump({'analysis': analysis, 'domain': domain, 'exit': rc, 'seconds': round(time.time() - t, 1)}, open(os.path.join(out, 'run.json'), 'w'))
    p = os.path.join(out, 'result.json')
    return json.load(open(p)) if os.path.exists(p) else None


def one(case, rel):
    c = CASES[case]; base = os.path.join(RUNS, f'{case}-{rel}'); n = 1
    while os.path.exists(os.path.join(base, f'attempt-{n}')): n += 1
    d = os.path.join(base, f'attempt-{n}'); os.makedirs(d)
    tok = admin()                                  # fetched per release: admin tokens are short-lived
    for cid, paths in c['clients']: ensure_client(cid, paths, tok)
    if c['mapper']: c['mapper'](tok, c['clients'][0][0])
    worker_net()
    client = front = None
    summary = dict(case=case, release=rel, attempt=n, client_ready=False, analyses={})
    try:
        client = c['start'](rel, d, c['clients'][0][0])
        summary['client_ready'] = wait_for(lambda: http_up(f'http://127.0.0.1:{CLIENT_HOST}/'), 240)
        if c['front']:
            front = subprocess.Popen([sys.executable, os.path.join(HERE, 'front.py'), str(FRONT), BASE + c['front']],
                                     stdout=open(os.path.join(d, 'front.out'), 'w'), stderr=subprocess.STDOUT)
            wait_for(lambda: http_up(f'http://127.0.0.1:{FRONT}/'), 60)
        domain = f'localhost:{FRONT}' if c['front'] else 'localhost:5050'
        summary['domain'] = domain
        time.sleep(3)
        res = worker('landscape_analysis', domain, landscape_config(), os.path.join(d, 'landscape_analysis'))
        idps = [i for i in (res or {}).get('recognized_idps', []) if i.get('idp_name') == 'KEYCLOAK' and i.get('element_coordinates_x') is not None]
        summary['analyses']['landscape_analysis'] = 'result' if res else 'no result'
        if idps:
            i = idps[0]
            tc = json.load(open(os.path.join(REPO, 'worker', 'tests', 'login_trace_analysis_google_custom.json')))
            tc.update(idp_name='KEYCLOAK', idp_integration=i.get('idp_integration', 'CUSTOM'), login_page_url=i['login_page_url'],
                      element_coordinates_x=i['element_coordinates_x'], element_coordinates_y=i['element_coordinates_y'],
                      element_width=i['element_width'], element_height=i['element_height'], idp_username=USER, idp_password=PW, idp_cookie_store='[]')
            for a in ANALYSES[1:]:
                r = worker(a, domain, tc, os.path.join(d, a)); summary['analyses'][a] = 'result' if r else 'no result'
        else:
            for a in ANALYSES[1:]: summary['analyses'][a] = 'not run: the landscape analysis recognised no Keycloak SSO button (these analysers take its coordinates)'
    finally:
        if front: front.terminate()
        if client: client.terminate()
        subprocess.run(['docker', 'rm', '-f', WNET], capture_output=True)
        json.dump(summary, open(os.path.join(d, 'summary.json'), 'w'), indent=1); print(json.dumps(summary))


if __name__ == '__main__':
    case = sys.argv[1]
    start_kc()
    try:
        for rel in (sys.argv[2:] or CASES[case]['releases']): one(case, rel)
    finally:
        subprocess.run(['docker', 'rm', '-f', KC], capture_output=True)
