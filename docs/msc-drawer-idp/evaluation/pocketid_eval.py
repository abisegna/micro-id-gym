"""IdP-side CVEs of Pocket ID (PREDICTIONS-IDP.md, I1-I3), official Docker images ghcr.io/pocket-id/pocket-id:
- I1 CVE-2026-28512 (v2.3.0 / v2.4.0): redirect_uri with userinfo '@' passes the callback pattern check -> I1.
  The advisory names v2.3.1, which was never tagged or published as an image; the fix commit 3a339e33 is first
  released in v2.4.0, and v2.3.0 is the last release before it.
- I2 CVE-2026-28513 (v2.3.0 / v2.4.0): code not bound to the client (&& for ||); commit b59e35cb is the release
  commit of v2.4.0, v2.3.0 the release before -> I3 of reference-oidc-idp-code.json.
- I3 CVE-2026-55834 (v2.8.0 / v2.9.0): prompt=none with an unregistered redirect_uri, logged-out browser -> I1.

Deployment (the same on both releases): user alice; client-a with the callback pattern http://rp.test:*/cb (a wildcard
port, which Pocket ID supports), client-b (callback http://rp-b.test:5106/cb), both confidential; alice has already
signed in to both clients (consent given in the setup, outside the capture). The RPs themselves are not run: their
hosts are in the Endpoint List only so that the browser's navigation to them is logged.
Sign-in without a passkey: an admin-generated one-time access token (POST /api/users/<id>/one-time-access-token with
the static API key), opened by the browser as the login-code link /lc/<token>.

Pocket ID's /authorize is a Svelte page: it calls the API (POST /api/oidc/authorize, and in 2.9.0 POST
/api/oidc/authorize/callback-url) and then sends the browser to the callback with window.location. No message of the
AS carries a Location header, so the scenarios use a real browser (clients/pocketid_browser.py, Playwright Chromium
through the User-Agent listener). T2 is taken from the wire: (a) where the AS's API response carries the target
(POST /api/oidc/authorize -> {code, callbackURL}), the Logger records callbackURL as its Location (redirectFields);
(b) where no AS response carries it (2.8.0 prompt=none: the page redirects with error=login_required without asking
the backend; 2.9.0 asks /callback-url, whose answer has no code or error), project_spa_redirects() turns the
navigation request of the browser to the callback, made by the AS's page, into an AS -> User-Agent AuthResponse whose
Location is the URL requested (Host header + path + query). The Logger's own output is kept as
events.logger.jsonl next to the projected events.jsonl. In 2.8.0 (I3) the navigation is the only trace of the
redirect: no AS response carries the target.
Usage: MSC_DEV=1 JAR=<v3 jar> UA_PORT=8093 CLIENT_PORT=8094 python3 evaluation/pocketid_eval.py [--smoke] [case ...]"""
import json, os, shutil, subprocess, sys, time, urllib.parse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import idp_runner as R
import requests

DEPS = os.path.join(R.ROOT, '.deps', 'pocket-id')
ENV = dict(l.strip().split('=', 1) for l in open(os.path.join(DEPS, '.env')) if '=' in l)   # APIKEY, ENCKEY (test values)
PORTS = {'v2.3.0': 5101, 'v2.4.0': 5102, 'v2.8.0': 5103, 'v2.9.0': 5104}
REG_A = 'http://rp.test:*/cb'                 # callback pattern registered for client-a
CB_A = 'http://rp.test:5105/cb'               # the redirect URI client-a uses (matches the pattern)
CB_B = 'http://rp-b.test:5106/cb'
RP_HOSTS = {'rp.test:5105': ['/cb'], 'rp-b.test:5106': ['/cb'], 'attacker': ['/cb']}
CASES = {
    'pocketid-28512': {'releases': ['v2.3.0', 'v2.4.0'], 'requirement': 'I1', 'model': 'reference-oidc-idp-authz.json',
                       'attack_uri': 'http://rp.test@attacker/cb', 'login': True},
    'pocketid-28513': {'releases': ['v2.3.0', 'v2.4.0'], 'requirement': 'I3', 'model': 'reference-oidc-idp-code.json',
                       'login': True, 'token': True},
    'pocketid-55834': {'releases': ['v2.8.0', 'v2.9.0'], 'requirement': 'I1', 'model': 'reference-oidc-idp-authz.json',
                       'attack_uri': 'http://attacker/cb', 'login': False, 'prompt': 'none'},
}
STATE = {}                                    # per release: user id, client secrets


def base(rel): return f'http://localhost:{PORTS[rel]}'
def cname(rel): return f'msc-idp-pocketid-{rel}'
def api(rel): return base(rel) + '/api'
H = {'X-API-Key': ENV['APIKEY']}


def up(rel):
    """Fresh container of the release, configured through the admin API (static API key), outside the capture."""
    subprocess.run(['docker', 'rm', '-f', '-v', cname(rel)], capture_output=True)
    p = PORTS[rel]
    subprocess.run(['docker', 'run', '-d', '--name', cname(rel), '-p', f'127.0.0.1:{p}:{p}', '-e', f'PORT={p}',
                    '-e', f'APP_URL={base(rel)}', '-e', f"ENCRYPTION_KEY={ENV['ENCKEY']}", '-e', f"STATIC_API_KEY={ENV['APIKEY']}",
                    '-e', 'DISABLE_RATE_LIMITING=true', '-e', 'ANALYTICS_DISABLED=true', '-e', 'VERSION_CHECK_DISABLED=true',
                    f'ghcr.io/pocket-id/pocket-id:{rel}'], check=True, capture_output=True)
    assert R.wait(base(rel) + '/healthz'), 'pocket-id not ready'
    time.sleep(1)
    u = requests.post(api(rel) + '/users', headers=H, json={'username': 'alice', 'email': 'alice@example.test', 'firstName': 'Alice',
                      'lastName': 'Test', 'displayName': 'Alice Test', 'isAdmin': False}).json()
    st = {'uid': u['id'], 'secret': {}}
    for cid, cbs in (('client-a', [REG_A]), ('client-b', [CB_B])):
        r = requests.post(api(rel) + '/oidc/clients', headers=H, json={'id': cid, 'name': cid, 'callbackURLs': cbs, 'isPublic': False, 'pkceEnabled': False})
        assert r.ok, r.text
        st['secret'][cid] = requests.post(api(rel) + f'/oidc/clients/{cid}/secret', headers=H).json()['secret']
    STATE[rel] = st
    # alice signs in to both clients once (consent), with her registered callbacks
    s = requests.Session()
    r = s.post(api(rel) + '/one-time-access-token/' + ota(rel))
    tok = r.cookies.get('access_token') or s.cookies.get('access_token')
    for cid, cb in (('client-a', CB_A), ('client-b', CB_B)):
        r = requests.post(api(rel) + '/oidc/authorize', cookies={'access_token': tok}, json={'clientID': cid, 'scope': 'openid profile', 'callbackURL': cb})
        assert r.ok and 'code' in r.json(), r.text


def down(rel):
    subprocess.run(['docker', 'rm', '-f', '-v', cname(rel)], capture_output=True)


def ota(rel):
    """Admin-generated one-time access token of alice (the user id is sent in the URL and in the body: v2.3.0 reads it
    from the body, later releases from the URL)."""
    uid = STATE[rel]['uid']
    r = requests.post(api(rel) + f'/users/{uid}/one-time-access-token', headers=H, json={'userId': uid, 'ttl': '15m'})
    return r.json()['token']


def browse(rel, url, login):
    args = {'proxy': f'http://127.0.0.1:{R.UA_PORT}', 'base': base(rel), 'url': url, 'login_token': ota(rel) if login else None,
            'wait_ms': 8000, 'consent': True}
    r = subprocess.run([os.path.join(DEPS, 'venv', 'bin', 'python'), os.path.join(R.ROOT, 'clients', 'pocketid_browser.py'), json.dumps(args)],
                       capture_output=True, text=True, timeout=120, env=dict(os.environ, PLAYWRIGHT_BROWSERS_PATH=os.path.join(DEPS, 'browsers')))
    if not r.stdout.strip(): raise RuntimeError('browser: ' + r.stderr[-500:])
    o = json.loads(r.stdout); o.pop('requests', None); o.pop('text', None)
    return o


def scenario(case, rel, sc):
    c = CASES[case]
    def f():
        q = {'response_type': 'code', 'client_id': 'client-a', 'scope': 'openid profile', 'state': f's-{sc}', 'nonce': 'n1',
             'redirect_uri': c['attack_uri'] if sc == 'attack' and 'attack_uri' in c else CB_A}
        if c.get('prompt'): q['prompt'] = c['prompt']
        o = browse(rel, base(rel) + '/authorize?' + urllib.parse.urlencode(q), c['login'])
        off = o.get('offsite') or ''
        target = off.split('?')[0]
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(off).query)
        summ = (f'browser sent to {target}' + (' with code' if 'code' in qs else '') + (f" with error={qs['error'][0]}" if 'error' in qs else '')) if off else 'no redirect'
        out = {'browser': o, 'summary': summ}
        if c.get('token') and 'code' in qs:
            cid = 'client-b' if sc == 'attack' else 'client-a'     # attack: the operator of client-b redeems client-a's code
            cs = R.client_session()
            r = cs.post(api(rel) + '/oidc/token', data={'grant_type': 'authorization_code', 'code': qs['code'][0], 'redirect_uri': CB_A,
                        'client_id': cid, 'client_secret': STATE[rel]['secret'][cid]}, timeout=30)
            ok = r.status_code == 200 and 'access_token' in r.text
            out['token'] = {'client_id': cid, 'status': r.status_code, 'tokens': ok, 'body': r.text[:120] if not ok else 'tokens'}
            out['summary'] = f"code of client-a redeemed by {cid}: {r.status_code}" + (' with tokens' if ok else f" ({r.text[:60]})")
        return out
    return f


def config(case):
    as_paths = {'/authorize': ['GET'], '/api/oidc/authorize': ['POST'], '/api/oidc/authorize/callback-url': ['POST'], '/api/oidc/token': ['POST']}
    cfg = R.logger_config(case, 'localhost:{PORT}', as_paths, 'rp.test:5105', {'/cb': ['GET']},
                          [{'label': 'AuthRequest', 'generic': 'Request', 'path': '/authorize'},
                           {'label': 'TokenRequest', 'generic': 'Request', 'path': '/api/oidc/token'},
                           {'label': 'TokenResponse', 'generic': 'Response', 'path': '/api/oidc/token'}])
    cfg['endpoints'] += [{'actor': 'Client', 'host': h, 'path': p, 'methods': ['GET']} for h, ps in RP_HOSTS.items() for p in ps if h != 'rp.test:5105']
    cfg['metadata'] = cfg['metadata'] + ['Host', 'iss', 'callbackURL']   # Host: to rebuild the URL of the navigation
    # the JSON field of the AS's API responses that the page navigates to (Logger v3-dev: recorded as Location)
    cfg['redirectFields'] = ['callbackURL']
    return cfg


def cfg_for(case, rel):
    c = json.loads(json.dumps(config(case)).replace('{PORT}', str(PORTS[rel])))
    return c


def project_spa_redirects(name):
    """T2 of a single-page AS: the navigation of the browser to the Client's callback, made by the AS's page with
    window.location, is recorded as the AS's redirect (AuthResponse, AS -> User-Agent, Location = the URL requested).
    Only User-Agent -> Client requests that carry code or error are projected, and only when no AuthResponse of the AS
    (a JSON response whose callbackURL the Logger records as Location, redirectFields) follows the AuthRequest; every
    other event is left as the Logger wrote it."""
    d = os.path.join(R.RUNS, name); src = os.path.join(d, 'events.jsonl'); raw = os.path.join(d, 'events.logger.jsonl')
    if not os.path.exists(src): return
    shutil.copyfile(src, raw)
    out = []; have_t2 = False
    for l in open(raw):
        e = json.loads(l); md = e.get('metadata', {})
        if e.get('label') == 'AuthRequest': have_t2 = False
        if e.get('label') == 'AuthResponse': have_t2 = True   # the AS's own response already carries the target
        if (not have_t2 and e.get('src') == 'User-Agent' and e.get('dst') == 'Client' and e.get('status') == 'sent'
                and ('code' in md or 'error' in md)):
            path = (e.get('http') or ' /').split(' ', 1)[1].split('?')[0]
            query = urllib.parse.urlencode([(k, v['value']) for k, v in md.items() if v.get('location') == 'query'])
            loc = f"http://{md['Host']['value']}{path}" + (f'?{query}' if query else '')
            nmd = {k: dict(v, location='location query') for k, v in md.items() if v.get('location') == 'query'}
            nmd['Location'] = {'value': loc, 'location': 'navigation by the AS page (window.location)'}
            e = {'id': e['id'] + '-t2', 'src': 'AS', 'dst': 'User-Agent', 'genericLabel': 'Error' if 'error' in md else 'Response',
                 'label': 'AuthResponse', 'http': 'script redirect -> ' + loc.split('?')[0], 'timestamp': e['timestamp'], 'status': 'received',
                 'metadata': nmd, 'anomalous': False, 'anomalies': [], 'projectedFrom': e['id']}
        out.append(e)
    with open(src, 'w') as f:
        for e in out: f.write(json.dumps(e) + '\n')


if __name__ == '__main__':
    todo = [a for a in sys.argv[1:] if not a.startswith('--')] or list(CASES)
    reps = 1 if '--smoke' in sys.argv else R.REPS
    for case in todo:
        c = CASES[case]; names = []
        for rel in c['releases']:
            up(rel)
            try:
                for sc in ('conforming', 'attack'):
                    for k in range(1, reps + 1):
                        n = f'{case}-{rel}-{sc}-{k}'
                        R.run(n, cfg_for(case, rel), lambda d: None, base(rel) + '/healthz', scenario(case, rel, sc), names)
                        project_spa_redirects(n)
            finally:
                down(rel)
        regs = {'C1': [CB_A], 'I1': [CB_A]}
        if c['model'] == 'reference-oidc-idp-authz.json': regs['I4'] = ['openid', 'profile', 'email', 'groups']
        m = R.model(case, c['model'], regs)
        R.summarize(case, c['releases'], ['conforming', 'attack'], m, c['requirement'], 'attack', names)
