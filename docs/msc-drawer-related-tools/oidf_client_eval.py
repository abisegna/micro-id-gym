"""OpenID Foundation conformance suite 5.3.5, RP (Client) test plan, on the affected and the fixed release of the OIDC
Client cases of the screening (../msc-drawer-unseen). Same plan, variants, waitTimeoutSeconds and procedure as the run on
the four development libraries (../msc-drawer-third-party-oidf/README.md, oidf_eval.py): one plan per case and release
(alias <case>-<release>, issuer http://localhost:8446/test/a/<alias>/), every module of the plan, a fresh Client per
module, a browser stand-in (plain HTTP, the suite's authorization endpoint has no login page) that drives one login, the
suite's own result (/api/info) and log (/api/log) saved. Differences: the suite runs from oidf-client/docker-compose.yml
(plain http on 8446, see there); the Clients are started by the screening harness (its start functions, its back-channel
forwarding: the MSC Logger's listener 8082 or socat), with the suite as their OpenID Provider; client id, secret and
redirect URI of the plan are those the Client is configured with (the test secret of the screening, read at run time).

Plan: oidcc-client-basic-certification-test-plan (client_secret_basic). A Client that authenticates with client_secret_post
(set-up test) runs oidcc-client-test-plan with client_auth_type=client_secret_post, response_type=code, restricted to the
modules of the basic plan (the client-secret-basic module does not exist there).

Notation (as make_results.py of the development run): P PASSED, W WARNING, S SKIPPED, F FAILED, R REVIEW, I = no result
(the Client never made the request that ends the module; stopped by the harness after 60 s).
Usage: python3 oidf_client_eval.py [--smoke] [--reuse] case [case ...]   (cases: see CASES; airflow is n.a., see README)
Raw: oidf-client-results/<case>-<release>/<module>/ (info.json, log.json, driver.json, client.log)."""
import json, os, re, subprocess, sys, time, urllib.parse
import requests

HERE = os.path.dirname(os.path.abspath(__file__)); UNSEEN = os.path.join(HERE, '..', 'msc-drawer-unseen')
sys.path.insert(0, os.path.join(UNSEEN, 'evaluation'))
import runner as R
SUITE = 'http://localhost:8446/'
OUT = os.path.join(HERE, 'oidf-client-results')
BASIC = 'oidcc-client-basic-certification-test-plan'
FULL = 'oidcc-client-test-plan'
BASIC_VARIANT = {'client_registration': 'static_client', 'request_type': 'plain_http_request'}
POST_VARIANT = {'client_registration': 'static_client', 'request_type': 'plain_http_request', 'response_type': 'code',
                'client_auth_type': 'client_secret_post', 'response_mode': 'default'}
WAIT_TIMEOUT = 10
# ports, for parallel lanes: the Clients' port (OIDF_PORT; Mattermost 5200 and Vikunja 5090 keep theirs) and the Logger's
# user-agent and back-channel listeners (OIDF_LOGGER)
P = int(os.environ.get('OIDF_PORT', '5050'))
UA, BC = (int(x) for x in os.environ.get('OIDF_LOGGER', '8081,8082').split(','))
SECRET = R.setup_realm.ENV['RP_CLIENT_SECRET']      # the screening's test secret (Keycloak .env), never written by this script
S = requests.Session(); S.trust_env = False


def api(method, path, **kw):
    r = S.request(method, SUITE + path, timeout=60, **kw); r.raise_for_status()
    return r.json() if r.content else None


def wait_status(mid, wanted, timeout):
    t0 = time.time(); st = None
    while time.time() - t0 < timeout:
        st = api('GET', f'api/info/{mid}').get('status')
        if st in wanted: return st
        time.sleep(0.5)
    return st


def kill_port(port):
    # as runner.kill_port, but never a Docker Desktop process (which holds the published ports of containers)
    for pid in subprocess.run(['lsof', '-ti', f'tcp:{port}', '-sTCP:LISTEN'], capture_output=True, text=True).stdout.split():
        comm = subprocess.run(['ps', '-o', 'comm=', '-p', pid], capture_output=True, text=True).stdout
        if 'docker' not in comm.lower() and 'vpnkit' not in comm.lower(): subprocess.run(['kill', pid])


def load(script):
    src = open(os.path.join(UNSEEN, 'evaluation', script)).read().split('R.check_frozen()')[0]
    g = {'__file__': os.path.join(UNSEEN, 'evaluation', script), '__name__': 'x'}; exec(compile(src, script, 'exec'), g); return g


def docker_rm(*names):
    for n in names: subprocess.run(['docker', 'rm', '-f', '-v', n], capture_output=True)


class Containers:
    def __init__(self, *names): self.names = names
    def terminate(self): docker_rm(*self.names)


# ---------------------------------------------------------------- browser stand-in
class Browser:
    def __init__(self):
        self.s = requests.Session(); self.s.trust_env = False; self.hops = []

    def req(self, url, data=None, json_body=None, headers=None):
        for c in self.s.cookies: c.secure = False          # browsers send Secure cookies to http://localhost
        try:
            r = self.s.request('POST' if (data is not None or json_body is not None) else 'GET', url, data=data, json=json_body,
                               headers=headers, allow_redirects=False, timeout=60)
        except Exception as e:
            self.hops.append({'url': url.split('?')[0], 'error': type(e).__name__}); return None
        self.hops.append({'url': url.split('?')[0], 'status': r.status_code}); return r

    def follow(self, url, data=None, stop=None, hops=12):
        r = None
        for _ in range(hops):
            if stop and urllib.parse.urlsplit(url).path == stop: return None, url
            r = self.req(url, data); data = None
            if r is None: return None, url
            loc = r.headers.get('Location')
            if r.is_redirect and loc: url = urllib.parse.urljoin(url, loc); continue
            self.hops[-1]['body'] = re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', r.text))[:300]
            return r, url
        return r, url


def plain(start):
    def go(b, case, rel): b.follow(start)
    return go


def nextauth_go(b, case, rel):
    r = b.req(f'http://localhost:{P}/api/auth/csrf')
    tok = r.json()['csrfToken'] if r is not None and r.ok else ''
    r, _ = b.follow(f'http://localhost:{P}/api/auth/signin/kc-a', {'csrfToken': tok, 'callbackUrl': f'http://localhost:{P}/', 'json': 'true'})
    # with json=true NextAuth answers {"url": <authorization URL>} instead of a redirect, as its signIn() client does
    try: url = r.json().get('url') if r is not None else None
    except ValueError: url = None
    if url: b.follow(url)
    b.req(f'http://localhost:{P}/api/auth/session'); b.hops[-1]['body'] = b.s.get(f'http://localhost:{P}/api/auth/session', timeout=30).text[:300]


def vikunja_go(b, case, rel):
    # Vikunja's frontend (as ../msc-drawer-unseen/clients/vikunja/browser.py): authorization URL built from /api/v1/info
    # with a random state kept in the browser, callback page, code posted to the API, then /api/v1/user
    app, key = 'http://localhost:5090', 'keycloak'
    info = b.req(app + '/api/v1/info').json()
    p = [x for x in info['auth']['openid_connect']['providers'] if x['key'] == key][0]
    redirect = f'{app}/auth/openid/{key}'; state = os.urandom(12).hex()
    url = (p['auth_url'] + ('&' if '?' in p['auth_url'] else '?') + urllib.parse.urlencode(
        {'client_id': p['client_id'], 'redirect_uri': redirect, 'response_type': 'code', 'scope': p.get('scope') or 'openid email profile', 'state': state}))
    _, cb = b.follow(url, stop=urllib.parse.urlsplit(redirect).path)
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(cb).query))
    b.req(cb)
    if q.get('state') != state: b.hops.append({'outcome': 'state mismatch (the page stops)'}); return
    r = b.req(f'{app}/api/v1/auth/openid/{key}/callback', json_body={'code': q.get('code', ''), 'redirect_url': redirect})
    tok = (r.json() if r is not None and r.headers.get('content-type', '').startswith('application/json') else {}).get('token')
    if r is not None: b.hops[-1]['body'] = r.text[:300]
    if tok:
        u = b.req(app + '/api/v1/user', headers={'Authorization': 'Bearer ' + tok}); b.hops[-1]['body'] = u.text[:300]


def mattermost_go(b, case, rel):
    b.s.headers['X-Requested-With'] = 'XMLHttpRequest'
    b.follow('http://localhost:5200/oauth/openid/login')
    r = b.req('http://localhost:5200/api/v4/users/me')
    if r is not None: b.hops[-1]['body'] = r.text[:300]


# ---------------------------------------------------------------- Clients (start functions of the screening harness)
def py_start(script, module=None):
    def start(case, rel, issuer, d):
        g = load(script)
        venv = g['RELEASES'][rel]       # Authlib: the same Client, with the UserInfo call after the library's accept
        root = os.path.join(UNSEEN, '..', 'msc-drawer-known-cves') if case == 'fastapi-users' else UNSEEN   # venv location as in the starter
        cwd = os.path.join(UNSEEN, 'clients') if module is None else os.path.join(HERE, 'oidf-client')
        env = dict(os.environ, DB=os.path.join(d, 'users.db'), HTTP_PROXY=f'http://127.0.0.1:{BC}', http_proxy=f'http://127.0.0.1:{BC}', NO_PROXY='', no_proxy='',
                   OIDC_DISCOVERY=R.DISCOVERY, CLIENT_ID=CASES[case]['cid'], CLIENT_SECRET=SECRET, REDIRECT_URI=CASES[case]['redirect'])
        return subprocess.Popen([os.path.join(root, venv, 'bin', 'python'), '-m', 'uvicorn', module or 'fastapi_users_client:app', '--host', '127.0.0.1', '--port', str(P)],
                                cwd=cwd, env=env, stdout=open(os.path.join(d, 'client.log'), 'w'), stderr=subprocess.STDOUT)
    return start


def roadiz_start(case, rel, issuer, d):
    # roadiz_eval.start (php:8.3-cli, the release's directory as /app), on port P: index.php fixes its redirect URI to
    # http://localhost:5050/callback, so on another port a copy with that one address changed is mounted over it
    name = 'msc-unseen-roadiz-run'; docker_rm(name)
    env = {'ISSUER': R.ISSUER, 'CLIENT_ID': CASES[case]['cid'], 'CLIENT_SECRET': SECRET, 'BACKCHANNEL_PROXY': f'http://host.docker.internal:{BC}'}
    a = ['docker', 'run', '-d', '--name', name, '-p', f'{P}:5050', '-v', os.path.join(UNSEEN, 'clients', 'roadiz', rel) + ':/app', '-w', '/app']
    if P != 5050:
        src = open(os.path.join(UNSEEN, 'clients', 'roadiz', rel, 'index.php')).read().replace('http://localhost:5050/callback', f'http://localhost:{P}/callback')
        open(os.path.join(d, 'index.php'), 'w').write(src); a += ['-v', os.path.join(d, 'index.php') + ':/app/index.php:ro']
    for k, v in env.items(): a += ['-e', f'{k}={v}']
    subprocess.run(a + ['php:8.3-cli', 'php', '-S', '0.0.0.0:5050', 'index.php'], capture_output=True)
    return Containers(name)


PROXY_ENV = {'HTTP_PROXY': f'http://host.docker.internal:{BC}', 'http_proxy': f'http://host.docker.internal:{BC}', 'NO_PROXY': '', 'no_proxy': '', 'NODE_USE_ENV_PROXY': '1'}


def nextauth_start(case, rel, issuer, d):
    # nextauth_eval.start, with provider kc-a (and kc-b, unused) on the suite
    name = 'msc-unseen-nextauth-run'; docker_rm(name)
    env = dict(PROXY_ENV, CLIENT_SECRET=SECRET, NEXTAUTH_SECRET=os.urandom(16).hex(), NEXTAUTH_URL=f'http://localhost:{P}',
               NEXT_TELEMETRY_DISABLED='1', KC_A_ISSUER=issuer.rstrip('/'), KC_B_ISSUER=issuer.rstrip('/'))
    a = ['docker', 'run', '-d', '--name', name, '-p', f'{P}:5050', '-v', os.path.join(UNSEEN, 'clients', 'nextauth', rel) + ':/app', '-w', '/app']
    # For the OIDF Suite runs only (as oidf-client/authlib_userinfo_wrap.py for Authlib): the Client uses idToken: true and
    # makes no UserInfo call, which the suite waits for. A copy of the built route adds a signIn event that, after NextAuth
    # has accepted the login (state check, token request, ID Token validation), calls the UserInfo Endpoint; nothing else changes.
    route = '.next/server/pages/api/auth/[...nextauth].js'
    js = open(os.path.join(UNSEEN, 'clients', 'nextauth', rel, route)).read()
    # openid-client (the library NextAuth uses for its own requests, through the same HTTP proxy) makes the call
    hook = ('session:{strategy:"jwt"},events:{signIn:async({account:A})=>{const{Issuer:I}=require("openid-client");'
            'const i=await I.discover(l["kc-a"]);const u=await new i.Client({client_id:"msc-oidf"}).userinfo(A.access_token);'
            'console.log("msc-oidf userinfo sub "+(u&&u.sub))}}')
    assert js.count('session:{strategy:"jwt"}') == 1 and 'l={"kc-a"' in js
    open(os.path.join(d, 'nextauth-route.js'), 'w').write(js.replace('session:{strategy:"jwt"}', hook))
    a += ['-v', os.path.join(d, 'nextauth-route.js') + ':/app/' + route + ':ro']
    for k, v in env.items(): a += ['-e', f'{k}={v}']
    subprocess.run(a + ['node:24-bookworm', 'npx', 'next', 'start', '-p', '5050'], capture_output=True)
    return Containers(name)


def vikunja_start(case, rel, issuer, d):
    # vikunja_eval.start, with provider 'keycloak' on the suite; socat forwards the container's localhost:8446 to the suite
    t = open(os.path.join(UNSEEN, 'clients', 'vikunja', 'config.yml.tmpl')).read().replace('__JWT__', os.urandom(16).hex())
    t = t.replace('http://localhost:8080/realms/msc-study', issuer).replace('__SECRET__', SECRET)
    open(os.path.join(d, 'vikunja-config.yml'), 'w').write(t)
    docker_rm('msc-unseen-vk-net', 'msc-unseen-vk-app')
    subprocess.run(['docker', 'run', '-d', '--name', 'msc-unseen-vk-net', '-p', '5090:3456', 'alpine/socat',
                    'TCP-LISTEN:8446,fork,reuseaddr', 'TCP:host.docker.internal:8446'], check=True, capture_output=True)
    subprocess.run(['docker', 'run', '-d', '--name', 'msc-unseen-vk-app', '--network', 'container:msc-unseen-vk-net', '--tmpfs', '/tmp:mode=1777',
                    '--tmpfs', '/db:mode=1777', '-v', os.path.join(d, 'vikunja-config.yml') + ':/app/vikunja/config.yml:ro', f'vikunja/vikunja:{rel}'],
                   check=True, capture_output=True)
    for _ in range(60):
        try:
            if requests.get('http://localhost:5090/api/v1/info', timeout=3).json().get('version'): break
        except Exception: pass
        time.sleep(1)
    return Containers('msc-unseen-vk-app', 'msc-unseen-vk-net')


def mattermost_start(case, rel, issuer, d):
    disc = S.get(issuer + '.well-known/openid-configuration', timeout=30).json()
    env = dict(os.environ, OIDC_DISCOVERY=issuer + '.well-known/openid-configuration', OIDC_AUTH=disc['authorization_endpoint'],
               OIDC_TOKEN=disc['token_endpoint'], OIDC_USERINFO=disc['userinfo_endpoint'], OIDC_CLIENT_ID=CASES[case]['cid'])
    env.setdefault('MSC_TEST_PASSWORD', 'Db-' + os.urandom(8).hex())   # the throw-away Postgres only: a value generated per run
    out = subprocess.run([os.path.join(HERE, 'oidf-client', 'mattermost_start.sh'), rel, '5200'], capture_output=True, text=True, env=env)
    open(os.path.join(d, 'client.log'), 'w').write(out.stdout + out.stderr)
    n = ('msc-unseen-mm-app-5200', 'msc-unseen-mm-db-5200', 'msc-unseen-mm-net-5200')
    return Containers(*n)


CASES = {
    'fastapi-users': dict(script='fastapi_users_eval.py', releases=['15.0.1', '15.0.2'], cid='msc-unseen-fastapi-users',
                          redirect=f'http://localhost:{P}/callback', start=py_start('fastapi_users_eval.py'), go=plain(f'http://localhost:{P}/login')),
    'authlib-cache': dict(script='authlib_cache_eval.py', releases=['1.6.10', '1.6.11'], cid='msc-unseen-authlib-cache',
                          redirect=f'http://localhost:{P}/cb', start=py_start('authlib_cache_eval.py', 'authlib_userinfo_wrap:app'), go=plain(f'http://localhost:{P}/login')),
    'roadiz': dict(script='roadiz_eval.py', releases=['2.7.17', '2.7.18'], cid='msc-unseen-roadiz', strip_issuer=True,
                   redirect=f'http://localhost:{P}/callback', start=roadiz_start, go=plain(f'http://localhost:{P}/login')),
    'mattermost': dict(releases=['11.0.3', '11.0.4'], cid='msc-unseen-mattermost', port=5200, logger=False,
                       redirect='http://localhost:5200/signup/openid/complete', start=mattermost_start, go=mattermost_go),
    'nextauth': dict(releases=['4.24.14', '4.24.15'], cid='msc-unseen-nextauth-a', redirect=f'http://localhost:{P}/api/auth/callback/kc-a',
                     start=nextauth_start, go=nextauth_go, ready_tries=240),
    'authlib-nonce': dict(script='authlib_nonce_eval.py', releases=['1.8.0', '1.9.0'], cid='msc-unseen-authlib-nonce',
                          redirect=f'http://localhost:{P}/cb', start=py_start('authlib_nonce_eval.py', 'authlib_userinfo_wrap:app'), go=plain(f'http://localhost:{P}/login')),
    'vikunja': dict(releases=['2.3.0', '2.4.0'], cid='msc-unseen-vikunja', port=5090, logger=False,
                    redirect='http://localhost:5090/auth/openid/keycloak', start=vikunja_start, go=vikunja_go),
}
# client authentication per case (set-up test; see CLIENT-OIDF-RESULTS.md): 'post' runs the comprehensive plan with
# client_secret_post restricted to the modules of the basic plan
# roadiz: client_secret_post (the suite's basic-plan set-up stops with 'ExtractClientCredentialsFromBasicAuthorizationHeader',
# see oidf-client-results/_invalid-first-run/roadiz-2_7_17/oidcc-client-test/log.json)
AUTH = dict({'mattermost': 'post', 'roadiz': 'post'}, **json.loads(os.environ.get('OIDF_AUTH', '{}')))


def logger(case, rel, d, port):
    for p in (UA, BC): kill_port(p)
    time.sleep(1)
    cfg = R.logger_config(f'oidf-{case}-{rel}', port, '/login', ['/callback'])
    cfg['listeners'] = {str(UA): 'User-Agent', str(BC): 'Client'}
    cfg['eventLog'] = os.path.relpath(os.path.join(d, 'backchannel.jsonl'), R.ROOT)
    json.dump(cfg, open(os.path.join(d, 'logger-config.json'), 'w'), indent=1)
    p = subprocess.Popen([R.JAVA, '-cp', R.JAR, 'eu.fbk.msclogger.StandaloneProxy', os.path.join(d, 'logger-config.json')], cwd=R.ROOT,
                         stdout=open(os.path.join(d, 'logger.out'), 'w'), stderr=subprocess.STDOUT)
    time.sleep(1.5); return p


def run_module(case, rel, plan_id, module, variant, outdir):
    c = CASES[case]; port = c.get('port', P); os.makedirs(outdir, exist_ok=True)
    created = api('POST', 'api/runner', params={'test': module, 'plan': plan_id, 'variant': json.dumps(variant)})
    mid = created['id']
    st = wait_status(mid, {'CONFIGURED', 'WAITING', 'FINISHED'}, 60)
    if st == 'CONFIGURED':
        api('POST', f'api/runner/{mid}'); wait_status(mid, {'WAITING', 'FINISHED'}, 60)
    issuer = api('GET', f'api/runner/{mid}').get('exposed', {}).get('issuer')
    R.ISSUER = issuer.rstrip('/') if c.get('strip_issuer') else issuer
    R.DISCOVERY = issuer + '.well-known/openid-configuration'
    kill_port(port)
    lp = logger(case, rel, outdir, port) if c.get('logger', True) else None
    client = None; b = Browser(); final = None
    try:
        client = c['start'](case, rel, issuer, outdir)
        ready = R.wait(port, tries=c.get('ready_tries', 120)); time.sleep(3)
        if not ready: b.hops.append({'error': 'client not ready'})
        try: c['go'](b, case, rel)
        except Exception as e: b.hops.append({'error': f'browser: {type(e).__name__}: {str(e)[:200]}'})
        final = wait_status(mid, {'FINISHED', 'INTERRUPTED'}, WAIT_TIMEOUT + 50)
        if final not in ('FINISHED', 'INTERRUPTED'):
            S.delete(SUITE + f'api/runner/{mid}', timeout=60); wait_status(mid, {'FINISHED', 'INTERRUPTED'}, 30)
    finally:
        if client is not None:
            if isinstance(client, subprocess.Popen):
                client.terminate()
                try: client.wait(10)
                except subprocess.TimeoutExpired: client.kill()
            else:
                name = getattr(client, 'name', None) or (client.names[0] if hasattr(client, 'names') else None)
                if name and not os.path.exists(os.path.join(outdir, 'client.log')):
                    open(os.path.join(outdir, 'client.log'), 'w').write((lambda o: o.stdout + o.stderr)(subprocess.run(['docker', 'logs', name], capture_output=True, text=True))[-20000:])
                client.terminate()
        if lp: lp.terminate()
        kill_port(port)
        for p in ((UA, BC) if lp else ()): kill_port(p)
    info = api('GET', f'api/info/{mid}'); log = api('GET', f'api/log/{mid}')
    json.dump(info, open(os.path.join(outdir, 'info.json'), 'w'), indent=1)
    json.dump(log, open(os.path.join(outdir, 'log.json'), 'w'), indent=1)
    json.dump({'module_id': mid, 'final_status': final, 'browser_hops': b.hops}, open(os.path.join(outdir, 'driver.json'), 'w'), indent=1)
    return {'case': case, 'release': rel, 'module': module, 'module_id': mid, 'status': info.get('status'), 'result': info.get('result'),
            'browser_final': b.hops[-1] if b.hops else None}


def detect_auth(case, rel):
    """Set-up test (not measured, as in the development run): oidcc-client-test of the basic plan; if the suite stops at
    the token request for lack of an Authorization header, the Client uses client_secret_post."""
    global OUT
    keep = OUT; OUT = os.path.join(keep, '_setup-tests')
    try: run_plan(case, rel, only={'oidcc-client-test'}, auth='basic')
    finally: OUT = keep
    log = json.load(open(os.path.join(keep, '_setup-tests', f'{case}-{rel}'.replace('.', '_'), 'oidcc-client-test', 'log.json')))
    return 'post' if any(e.get('src') == 'ExtractClientCredentialsFromBasicAuthorizationHeader' and e.get('result') == 'FAILURE' for e in log) else 'basic'


def run_plan(case, rel, only=None, auth=None):
    c = CASES[case]; auth = auth or AUTH.get(case) or detect_auth(case, rel)
    print(f'{case} {rel}: client authentication {auth}', flush=True)
    alias = f'{case}-{rel}'.replace('.', '_')
    config = {'alias': alias, 'description': f'{case} {rel}', 'waitTimeoutSeconds': WAIT_TIMEOUT,
              'client': {'client_id': c['cid'], 'client_secret': SECRET, 'redirect_uri': c['redirect']}}
    if auth == 'basic': plan = api('POST', 'api/plan', params={'planName': BASIC, 'variant': json.dumps(BASIC_VARIANT)}, json=config)
    else: plan = api('POST', 'api/plan', params={'planName': FULL, 'variant': json.dumps(POST_VARIANT)}, json=config)
    basic_modules = None
    if auth != 'basic':
        mods = [p for p in api('GET', 'api/plan/available') if p['planName'] == BASIC][0]['modules']
        basic_modules = [m['testModule'] if isinstance(m, dict) else m for m in mods]
    base = os.path.join(OUT, alias); os.makedirs(base, exist_ok=True)
    rows = []
    for m in plan['modules']:
        name = m['testModule']
        if only and name not in only: continue
        if basic_modules is not None and name not in basic_modules: continue
        if '--reuse' in sys.argv and os.path.exists(os.path.join(base, name, 'info.json')):
            info = json.load(open(os.path.join(base, name, 'info.json')))
            rows.append({'case': case, 'release': rel, 'module': name, 'module_id': info.get('testId'), 'status': info.get('status'),
                         'result': info.get('result'), 'reused': True}); continue
        row = run_module(case, rel, plan['id'], name, m.get('variant', {}), os.path.join(base, name))
        print(json.dumps(row), flush=True); rows.append(row)
    cfg = dict(config, client=dict(config['client'], client_secret='REDACTED'))
    json.dump({'plan_id': plan['id'], 'plan': BASIC if auth == 'basic' else FULL, 'variant': BASIC_VARIANT if auth == 'basic' else POST_VARIANT,
               'config': cfg, 'rows': rows}, open(os.path.join(base, 'summary.json'), 'w'), indent=1)
    return rows


if __name__ == '__main__':
    a = [x for x in sys.argv[1:] if not x.startswith('--')]
    if '--smoke' in sys.argv:       # set-up test, not measured: oidcc-client-test only, on the release given
        OUT = os.path.join(OUT, '_setup-tests')
        print(run_plan(a[0], a[1], only={'oidcc-client-test'})); sys.exit()
    allrows = []
    for case in a:
        for rel in CASES[case]['releases']:
            allrows += run_plan(case, rel)
    json.dump(allrows, open(os.path.join(OUT, f'all-{"-".join(a)}.json'), 'w'), indent=1)
