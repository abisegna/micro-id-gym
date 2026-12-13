"""Run-time protection tools of the SSO literature on the Client-side cases, affected and fixed release.

  wpse        WPSE 0.4 (Calzavara et al., USENIX Security 2018), Chrome extension (Manifest V2), unchanged code plus two
              protocol specifications for the local Keycloak (wpse/WPSE-KEYCLOAK.diff), loaded in Chromium 136 (Playwright 1.52;
              Manifest V2 re-enabled with --disable-features=ExtensionManifestV2Unsupported,ExtensionManifestV2Disabled).
  bulwark-sw  Bulwark's generated service-worker monitor for an OAuth RP (Veronese et al., ESORICS 2020;
              bulwark/monitors/oauth_rp_serviceworker of secgroup/bulwark-experiments), with the adaptations of
              bulwark/BULWARK-SW.diff and a configuration per Client; served on the Client's origin by a proxy in front
              of the Client (bulwark/shim.py), since the Clients are third-party code.
  none        the same browser and scenarios without a monitor (what each release does by itself).

Scenarios (the same for every tool, case and release; the browser is a real Chromium driven by Playwright):
  conforming     the user logs in.
  state-forged   the user logs in; the state of the IdP's redirect to the callback is replaced before the browser follows it.
  state-removed  as above, the state is removed.
  login-csrf     the attacker logs in with their own account in another HTTP session and keeps the callback URL; the
                 victim's browser, which started no login, opens it. With bulwark-sw the victim has visited the Client
                 before (the service worker is installed); login-csrf-cold is the same without that visit.
  code-injected  the user starts a login (own state); the callback is delivered with that state and the attacker's code
                 (authorization code injection; used for cases whose flaw is not in the state check).

The tool code is not in this repository: MONITORS_SCRATCH names the directory that holds it (wpse/run/wpse,
bulwark/src, pw-browsers). Every run gets a new directory under runs/ (never overwritten); codes, states and tokens are
replaced by salted tags (equal values get equal tags within one invocation).

Usage: MONITORS_SCRATCH=<dir> <python with playwright 1.52> monitors_eval.py --tool wpse|bulwark-sw|none
           [--case NAME ...] [--scenario NAME ...] [--release R ...]"""
import argparse, hashlib, html, json, os, re, shutil, subprocess, sys, tempfile, time, urllib.parse
import requests
from playwright.sync_api import sync_playwright

HERE = os.path.dirname(os.path.abspath(__file__)); RT = os.path.dirname(HERE); DOCS = os.path.dirname(RT)
SCRATCH = os.environ['MONITORS_SCRATCH']
os.environ.setdefault('RT_PORT', '9150')
os.environ.setdefault('PLAYWRIGHT_BROWSERS_PATH', os.path.join(SCRATCH, 'pw-browsers'))
sys.path.insert(0, RT)
import known_cves_cases as K
R = K.R
K.PROXY = {}; K.BC_PORT = 8080           # no MSC Logger in these runs: the Clients reach Keycloak directly
K.BA_MODULES = os.environ.get('BA_MODULES', os.path.join(SCRATCH, 'ba'))
PORT = K.PORT; BASE = K.BASE; SHIM_PORT = int(os.environ.get('SHIM_PORT', '9160'))
KC_AUTH = R.ISSUER + '/protocol/openid-connect/auth'
ENV = R.setup_realm.ENV
VICTIM, ATTACKER, PW = ENV['TEST_USER'], 'moscan-attacker', ENV['TEST_USER_PASSWORD']
MITM = os.path.join(DOCS, '..', '..', 'related-tools', '.venv-moscan', 'bin', 'mitmdump')
UNSEEN = os.path.join(DOCS, 'msc-drawer-unseen')


def fastapi_users(rel, d):
    venv = {'15.0.1': '.venv-fastapiusers-1501', '15.0.2': '.venv-fastapiusers-1502'}[rel]
    env = dict(os.environ, OIDC_DISCOVERY=R.DISCOVERY, CLIENT_ID='msc-unseen-fastapi-users', CLIENT_SECRET=K.SECRET,
               REDIRECT_URI=BASE + '/callback', DB=os.path.join(d, 'users.db'))
    return subprocess.Popen([os.path.join(K.KC, venv, 'bin', 'python'), '-m', 'uvicorn', 'fastapi_users_client:app', '--host', '127.0.0.1', '--port', str(PORT)],
                            cwd=os.path.join(UNSEEN, 'clients'), env=env, stdout=open(os.path.join(d, 'client.out'), 'w'), stderr=subprocess.STDOUT)


CASES = dict(K.CASES)
CASES['fastapi-users'] = dict(releases=['15.0.1', '15.0.2'], cid='msc-unseen-fastapi-users', redirect=BASE + '/callback', login=BASE + '/login',
                              cb='/callback', final=None, start=fastapi_users)
DEFAULT_SCENARIOS = {'fastapi-sso': ['conforming', 'state-forged', 'state-removed', 'login-csrf'],
                     'authlib-csrf': ['conforming', 'state-forged', 'state-removed', 'login-csrf'],
                     'better-auth': ['conforming', 'state-forged', 'state-removed', 'login-csrf'],
                     'fastapi-users': ['conforming', 'state-forged', 'state-removed', 'login-csrf'],
                     'social-auth': ['conforming', 'state-forged', 'login-csrf', 'code-injected']}

SALT = os.urandom(8)
def tag(v): return hashlib.sha256(SALT + v.encode()).hexdigest()[:8]
_PARAMS = r'code|state|session_state|session_code|execution|tab_id|client_data|nonce|access_token|id_token|refresh_token|code_challenge'
def red(s):
    s = str(s)
    s = re.sub(r'\b(' + _PARAMS + r')(=|%3D)([^&\s"\'<>%]+(?:%(?!26)[0-9A-Fa-f]{2}[^&\s"\'<>%]*)*)', lambda m: f'{m.group(1)}=<{m.group(1)}:{tag(m.group(3))}>', s)
    s = re.sub(r'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_.-]+', lambda m: f'<jwt:{tag(m.group(0))}>', s)
    s = re.sub(r'_WPSE_.*?_WPSE_', '<wpse-dummy>', s)
    s = re.sub(r'(?<![A-Za-z0-9_\-.~/:])(?=[A-Za-z0-9_\-.~]*\d)(?!https?:)[A-Za-z0-9_\-.~]{20,}', lambda m: f'<v:{tag(m.group(0))}>', s)
    return s


def events_since(cid, t0):
    """Code-to-token events of the Client since t0 whose code was issued for a redirect URI on this harness's port (the
    LOGIN event of the same code_id names it), so that a parallel lane with the same Keycloak client is not counted."""
    tok = R.setup_realm.admin()
    _, ev = R.setup_realm.call('GET', '/admin/realms/msc-study/events?max=300&client=' + cid, token=tok)
    ev = [e for e in sorted(ev or [], key=lambda e: e['time']) if e['time'] >= t0]
    mine = {e['details'].get('code_id') for e in ev if e['type'] == 'LOGIN' and (e.get('details') or {}).get('redirect_uri', '').startswith(BASE + '/')}
    out = []
    for e in ev:
        if not e['type'].startswith('CODE_TO_TOKEN'): continue
        cidv = (e.get('details') or {}).get('code_id')
        if cidv in mine: out.append(e['type'])
        elif cidv is None: out.append(e['type'] + ' (no code_id: lane unknown)')
    return out


def ensure_redirect(cid, uri):
    """The Client's redirect URI on this harness's port is added to its Keycloak client (nothing is removed)."""
    tok = R.setup_realm.admin(); found = R.setup_realm.call('GET', f'/admin/realms/msc-study/clients?clientId={cid}', token=tok)[1]
    if not found: R.ensure_client(cid, [uri]); added = 'client created'
    else:
        cl = found[0]
        if uri in cl['redirectUris']: return
        cl['redirectUris'].append(uri); st, _ = R.setup_realm.call('PUT', f"/admin/realms/msc-study/clients/{cl['id']}", cl, tok); assert st == 204, st
        added = 'redirect URI added'
    open(os.path.join(SCRATCH, 'keycloak-changes.log'), 'a').write(f'{time.strftime("%F %T")} {cid} {uri} {added}\n')


def attacker_callback(case, log):
    """The attacker's login in a separate HTTP session (no monitor): returns the query of the callback, not delivered."""
    s = requests.Session(); s.trust_env = False
    def req(url, data=None):
        for c in s.cookies: c.secure = False
        return s.request('POST' if data is not None else 'GET', url, data=data, allow_redirects=False, timeout=30)
    url, data, r = case['login'], None, None
    for _ in range(14):
        if urllib.parse.urlparse(url).path == case['cb'] and urllib.parse.urlparse(url).netloc == urllib.parse.urlparse(BASE).netloc:
            log.append('attacker: callback URL captured, not delivered'); return urllib.parse.urlparse(url).query, s
        r = req(url, data); data = None
        loc = r.headers.get('Location')
        if loc: url = urllib.parse.urljoin(url, loc); continue
        m = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]*)"', r.text)
        if not m: break
        url, data = html.unescape(m.group(1)), {'username': ATTACKER, 'password': PW, 'credentialId': ''}
    log.append(f'attacker: CAPTURE FAILED at {red(url)} status {r.status_code if r is not None else None}'); return None, s


def new_run_dir(tool, rid):
    k = 1
    while os.path.exists(os.path.join(HERE, 'runs', tool, f'{rid}-{k}')): k += 1
    d = os.path.join(HERE, 'runs', tool, f'{rid}-{k}'); os.makedirs(d); return d, k


def sw_files(case, work):
    """Bulwark's generated RP monitor with the adaptations of bulwark/BULWARK-SW.diff and this Client's configuration."""
    src = os.path.join(SCRATCH, 'bulwark', 'src', 'bulwark', 'monitors', 'oauth_rp_serviceworker'); out = os.path.join(work, 'sw'); os.makedirs(out)
    sw = open(os.path.join(src, 'sw.js')).read()
    assert sw.count('("https")') == 4; sw = sw.replace('("https")', '("http")')
    open(os.path.join(out, 'sw.js'), 'w').write(sw)
    shutil.copy(os.path.join(src, 'sw_include.js'), out)
    shutil.copy(os.path.join(SCRATCH, 'bulwark', 'src', 'casestudies-src', 'artificial_rp', 'extensions', 'sw_monitor', 'install.js'), out)
    cfg = open(os.path.join(src, 'sw_config_auth_server.js')).read()
    a = urllib.parse.urlparse(KC_AUTH); c = urllib.parse.urlparse(case['login'])
    for name, val in (('h', c.netloc), ('fb', a.netloc), ('loginpath', c.path), ('callbackpath', case['cb']), ('oauthpath', a.path), ('appid', case['cid'])):
        cfg, n = re.subn(r'(?m)^const ' + name + r' = ".*"$', f'const {name} = "{val}"', cfg); assert n == 1, name
    open(os.path.join(out, 'sw_config_auth_server.js'), 'w').write(cfg)
    return out


def one(tool, name, rel, scenario):
    case = CASES[name]; rid = f'{name}-{rel}-{scenario}'; d, k = new_run_dir(tool, rid)
    work = tempfile.mkdtemp(prefix=f'{tool}-{rid}-', dir=os.path.join(SCRATCH, 'work'))
    log, tool_log, net = [], [], []
    R.kill_port = lambda p: None
    assert not subprocess.run(['lsof', '-ti', f'tcp:{PORT}', '-sTCP:LISTEN'], capture_output=True, text=True).stdout.strip(), f'port {PORT} in use'
    client = case['start'](rel, work); ok = R.wait(PORT, tries=120); time.sleep(2)
    if not ok: log.append('CLIENT NOT READY')
    shim = None; args = ['--headless=new', '--no-first-run', '--no-default-browser-check']
    if tool == 'wpse':
        ext = os.path.join(SCRATCH, 'wpse', 'run', 'wpse'); args += [f'--disable-extensions-except={ext}', f'--load-extension={ext}', '--disable-features=ExtensionManifestV2Unsupported,ExtensionManifestV2Disabled']
    if tool == 'bulwark-sw':
        swd = sw_files(case, work)
        env = dict(os.environ, SHIM_CLIENT=urllib.parse.urlparse(BASE).netloc, SHIM_SW_DIR=swd, SHIM_LOGIN=urllib.parse.urlparse(case['login']).path, SHIM_CB=case['cb'], SHIM_AUTH=KC_AUTH)
        shim = subprocess.Popen([MITM, '-q', '-s', os.path.join(HERE, 'bulwark', 'shim.py'), '--listen-host', '127.0.0.1', '--listen-port', str(SHIM_PORT)],
                                env=env, stdout=open(os.path.join(work, 'shim.out'), 'w'), stderr=subprocess.STDOUT)
        time.sleep(4); args += [f'--proxy-server=http=127.0.0.1:{SHIM_PORT}', '--proxy-bypass-list=<-loopback>']
    t0 = int(time.time() * 1000); result = {}
    try:
        with sync_playwright() as p:
            ctx = p.chromium.launch_persistent_context(os.path.join(work, 'profile'), headless=False, args=args)
            if tool == 'wpse':
                bg = ctx.background_pages[0] if ctx.background_pages else ctx.wait_for_event('backgroundpage', timeout=15000)
                bg.on('console', lambda m: tool_log.append(f'[{m.type}] {m.text}'))
                time.sleep(1.5)
            page = ctx.new_page()
            def on_resp(r):
                u = urllib.parse.urlparse(r.url)
                if r.request.resource_type in ('document', 'xhr', 'fetch') or r.status >= 400:
                    net.append(f'response {r.status} {r.request.method} {red(r.url)}' + (' [from service worker]' if r.from_service_worker else ''))
            page.on('response', on_resp)
            page.on('requestfailed', lambda r: net.append(f'request FAILED {r.method} {red(r.url)} ({r.failure})'))
            page.on('console', lambda m: net.append(f'page console [{m.type}] {red(m.text)[:300]}'))

            def goto(url, what):
                try:
                    r = page.goto(url, wait_until='load', timeout=30000); log.append(f'{what}: {r.status if r else None} {red(page.url)}')
                except Exception as e:
                    log.append(f'{what}: navigation error {red(str(e).splitlines()[0])}')

            def kc_login():
                try:
                    page.wait_for_selector('#kc-form-login', timeout=15000)
                except Exception:
                    log.append(f'no Keycloak login form; page {red(page.url)}'); return False
                page.fill('#username', VICTIM); page.fill('#password', PW)
                try:
                    with page.expect_navigation(wait_until='load', timeout=30000): page.click('#kc-login')
                except Exception as e:
                    log.append(f'after login form: navigation error {red(str(e).splitlines()[0])}')
                try: page.wait_for_load_state('networkidle', timeout=8000)
                except Exception: pass
                return True

            def start_login():
                goto(case['login'], 'login start')
                if tool == 'bulwark-sw':            # the page with the link to the IdP (bulwark/shim.py): follow the link
                    try:
                        href = page.get_attribute('a#idp-link', 'href', timeout=5000); goto(href, 'link to the IdP')
                    except Exception as e:
                        log.append(f'no link to the IdP on the login page: {red(str(e).splitlines()[0])}')

            if tool == 'bulwark-sw' and scenario != 'login-csrf-cold':
                goto(BASE + '/sw-install.html', 'monitor installation page')
                for _ in range(40):
                    try:
                        if page.evaluate('() => !!navigator.serviceWorker.controller'): break
                    except Exception: pass
                    time.sleep(0.5)
                try: log.append('service worker controls the page: ' + str(page.evaluate('() => !!navigator.serviceWorker.controller')))
                except Exception as e: log.append('service worker check failed: ' + red(str(e).splitlines()[0]))

            if scenario in ('state-forged', 'state-removed'):
                def tamper(route):
                    resp = route.fetch(max_redirects=0); loc = resp.headers.get('location'); h = dict(resp.headers)
                    if loc and urllib.parse.urlparse(loc).path == case['cb']:
                        u = urllib.parse.urlparse(loc); q = urllib.parse.parse_qsl(u.query, keep_blank_values=True)
                        q = [(a, 'forged-' + os.urandom(12).hex() if a == 'state' else b) for a, b in q] if scenario == 'state-forged' else [(a, b) for a, b in q if a != 'state']
                        h['location'] = urllib.parse.urlunparse(u._replace(query=urllib.parse.urlencode(q)))
                        log.append(f'IdP redirect rewritten ({scenario}): {red(loc)} -> {red(h["location"])}')
                    route.fulfill(status=resp.status, headers=h, body=resp.body())
                ctx.route('**/login-actions/authenticate**', tamper)
                start_login(); kc_login()
            elif scenario == 'conforming':
                start_login(); kc_login()
            elif scenario in ('login-csrf', 'login-csrf-cold'):
                q, _ = attacker_callback(case, log)
                if q: goto(BASE + case['cb'] + '?' + q, 'victim opens the attacker\'s callback')
            elif scenario == 'code-injected':
                q, _ = attacker_callback(case, log)
                acode = dict(urllib.parse.parse_qsl(q or '')).get('code')
                def inject(route):
                    resp = route.fetch(max_redirects=0); loc = resp.headers.get('location'); h = dict(resp.headers)
                    if loc and urllib.parse.urlparse(loc).path == case['cb'] and acode:
                        u = urllib.parse.urlparse(loc); q2 = [(a, acode if a == 'code' else b) for a, b in urllib.parse.parse_qsl(u.query, keep_blank_values=True)]
                        h['location'] = urllib.parse.urlunparse(u._replace(query=urllib.parse.urlencode(q2)))
                        log.append(f'IdP redirect rewritten (code-injected): {red(loc)} -> {red(h["location"])}')
                    route.fulfill(status=resp.status, headers=h, body=resp.body())
                ctx.route('**/login-actions/authenticate**', inject)
                start_login(); kc_login()
            time.sleep(1.5)
            try: body = re.sub(r'\s+', ' ', page.inner_text('body', timeout=5000))[:300]
            except Exception as e: body = 'unreadable: ' + str(e).splitlines()[0]
            result['final_url'] = red(page.url); result['final_page'] = red(body)
            if case.get('final') and not page.url.startswith('chrome'):
                try:
                    r = ctx.request.get(case['final'], timeout=15000) if tool != 'bulwark-sw' else None
                    if r is not None: result['account_page'] = f'{r.status} ' + red(re.sub(r'\s+', ' ', r.text())[:200])
                except Exception as e: result['account_page'] = 'error ' + red(str(e).splitlines()[0])
            time.sleep(0.5); ctx.close()
    except Exception as e:
        log.append('HARNESS ERROR ' + red(repr(e))[:600])
    time.sleep(1)
    try: result['idp_code_to_token'] = events_since(case['cid'], t0)
    except Exception as e: result['idp_code_to_token'] = 'unavailable: ' + repr(e)[:100]
    if shim: shim.terminate()
    client.terminate()
    if hasattr(client, 'wait'):
        try: client.wait(10)
        except Exception: client.kill()
    for _ in range(20):
        if not subprocess.run(['lsof', '-ti', f'tcp:{PORT}', '-sTCP:LISTEN'], capture_output=True, text=True).stdout.strip(): break
        time.sleep(0.5)
    tool_log = [red(l) for l in tool_log]
    blocked = [l for l in tool_log if 'Blocked' in l or 'Integrity check failed' in l or 'Attack detected' in l]
    sw418 = [l for l in net if l.startswith('response 418')]
    result.update(run=f'{tool}/{rid}-{k}', tool=tool, case=name, release=rel, scenario=scenario, tool_blocking_lines=blocked + sw418,
                  callback_reached_client=any(re.match(r'response \d+ GET ' + re.escape(BASE + case['cb']), l) and not l.startswith('response 418') for l in net))
    open(os.path.join(d, 'browser.log'), 'w').write('\n'.join(log + ['--- network (documents, XHR, errors) ---'] + net) + '\n')
    if tool == 'wpse': open(os.path.join(d, 'wpse-background-console.log'), 'w').write('\n'.join(tool_log) + '\n')
    if tool == 'bulwark-sw' and os.path.exists(os.path.join(work, 'shim.out')):
        open(os.path.join(d, 'shim.log'), 'w').write(red(open(os.path.join(work, 'shim.out')).read()))
        result['callback_reached_client'] = 'callback request reached the Client' in open(os.path.join(work, 'shim.out')).read()
    json.dump(result, open(os.path.join(d, 'run.json'), 'w'), indent=1)
    shutil.rmtree(work, ignore_errors=True)
    return result


if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('--tool', required=True, choices=['wpse', 'bulwark-sw', 'none'])
    ap.add_argument('--case', nargs='*'); ap.add_argument('--scenario', nargs='*'); ap.add_argument('--release', nargs='*')
    A = ap.parse_args(); os.makedirs(os.path.join(SCRATCH, 'work'), exist_ok=True)
    for name in (A.case or list(DEFAULT_SCENARIOS)):
        c = CASES[name]; ensure_redirect(c['cid'], c['redirect'])
        for rel in (A.release or c['releases']):
            for sc in (A.scenario or DEFAULT_SCENARIOS[name]):
                r = one(A.tool, name, rel, sc)
                print(json.dumps({k: r.get(k) for k in ('run', 'final_url', 'final_page', 'account_page', 'idp_code_to_token', 'tool_blocking_lines', 'callback_reached_client')}), flush=True)
