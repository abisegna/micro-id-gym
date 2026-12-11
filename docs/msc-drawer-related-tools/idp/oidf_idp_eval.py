"""OpenID Foundation conformance suite 5.3.5, OP test plans, on the affected and the fixed release of each IdP-side
case (see ../IDP-RESULTS.md). Suite: compose project in oidf/ (base URL https://oidf.localhost:8443, development mode).

Plans (static client, client_secret_basic unless the deployment says otherwise):
- oidcc-basic-certification-test-plan (all modules, response_type=code);
- oidcc-test-plan restricted to the redirect_uri modules that the basic plan does not contain
  (EXTRA_MODULES), response_type=code;
- for the implicit cases (deployment attribute implicit=True), oidcc-implicit-certification-test-plan
  (response_type id_token) restricted to the same redirect_uri modules plus oidcc-server.
For each module: a fresh Playwright browser context (headless Chromium), signed in to the IdP first (as the tester
would be) except in oidcc-prompt-none-not-logged-in, which the suite runs with a logged-out browser; the browser
visits every URL the suite asks for (/api/runner/<id>, browser.urls), the deployment's handler acts on the IdP's pages
(login form or consent button), and the harness waits for the module to finish. A module that is still WAITING after
the browser is done (the suite waits for a screenshot of the IdP's error page: the OP did not redirect) is recorded as
WAITING and stopped. Raw: ../idp-results/oidf/<deployment>-<release>/<plan>/<module>/ (info.json, log.json, driver.json).
Usage: python oidf_idp_eval.py <deployment> <release> [...]"""
import json, os, sys, time, urllib.parse
import requests
from playwright.sync_api import sync_playwright
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import deployments as D

SUITE = 'https://oidf.localhost:8443/'
CA = os.environ.get('SUITE_CA', '/private/tmp/claude-501/s/326614501222/scratchpad/ca/ca.crt')
OUT = os.path.join(D.HERE, '..', 'idp-results', 'oidf')
# with a static client and response_type=code, the only redirect_uri module of oidcc-test-plan that the basic plan
# lacks is oidcc-redirect-uri-query-added (query-mismatch, regfrag, ... need dynamic registration); the plan needs discovery
EXTRA_MODULES = ['oidcc-redirect-uri-query-added']
IMPLICIT_MODULES = ['oidcc-server', 'oidcc-ensure-registered-redirect-uri', 'oidcc-response-type-missing',
                    'oidcc-prompt-none-not-logged-in']
import urllib3; urllib3.disable_warnings()
# the throw-away CA's certificate lacks the extensions that Python 3.13+ requires (strict X.509); the suite is local
S = requests.Session(); S.verify = False; S.trust_env = False


def api(method, path, **kw):
    r = S.request(method, SUITE + path, timeout=60, **kw)
    r.raise_for_status()
    return r.json() if r.content else None


def info(mid): return api('GET', f'api/info/{mid}')


def wait_status(mid, wanted, timeout):
    t0 = time.time(); st = None
    while time.time() - t0 < timeout:
        st = info(mid).get('status')
        if st in wanted: return st
        time.sleep(0.5)
    return st


def local(url):
    h = urllib.parse.urlsplit(url).hostname or ''
    return h in ('localhost', '127.0.0.1') or h.endswith('.localhost') or url.startswith(('data:', 'about:', 'blob:'))


def drive(dep, mid, module, pw, hold=4):
    """Visit the URLs the suite gives to the browser; return the browser record."""
    rec = {'visits': []}
    b = pw.chromium.launch(headless=True)
    ctx = b.new_context(ignore_https_errors=True)
    ctx.route('**/*', lambda route: route.continue_() if local(route.request.url) else route.abort())
    for pattern, hdrs in (getattr(dep, 'extra_headers', lambda: None)() or {}).items():
        ctx.route(pattern, lambda route, request=None, h=hdrs: route.continue_(headers={**route.request.headers, **h}))
    if module != 'oidcc-prompt-none-not-logged-in':
        rec['prelogin'] = dep.prelogin_playwright(ctx)
    page = ctx.new_page()
    visited = set(); t0 = time.time()
    while time.time() - t0 < 120:
        st = info(mid).get('status')
        if st in ('FINISHED', 'INTERRUPTED'): break
        br = api('GET', f'api/runner/{mid}').get('browser', {}) if st != 'FINISHED' else {}
        todo = [u for u in br.get('urls', []) if u not in visited]
        if not todo:
            if rec['visits'] and time.time() - rec['visits'][-1]['t'] > 12: break     # nothing more to do
            time.sleep(1); continue
        u = todo[0]; visited.add(u)
        v = {'t': time.time(), 'url': u[:400]}
        try:
            page.goto(u, wait_until='commit', timeout=20000)
        except Exception as e:
            v['goto_error'] = str(e)[:200]
        end = time.time() + hold
        while time.time() < end:
            if dep.popup:
                try:
                    r = dep.popup(page)
                    if r: v.setdefault('handler', []).append(r); end = max(end, time.time() + hold)
                except Exception as e:
                    v['handler_error'] = str(e)[:200]
            try:
                if page.url.startswith(SUITE): pass
            except Exception: pass
            page.wait_for_timeout(500)
        try: v['final_url'] = page.url[:400]
        except Exception: pass
        try: v['text'] = page.inner_text('body', timeout=1000)[:300]
        except Exception: pass
        rec['visits'].append(v)
    b.close()
    return rec


def run_module(dep, plan_id, module, variant, outdir, pw):
    os.makedirs(outdir, exist_ok=True)
    created = api('POST', 'api/runner', params={'test': module, 'plan': plan_id, 'variant': json.dumps(variant)})
    mid = created['id']
    st = wait_status(mid, {'CONFIGURED', 'WAITING', 'FINISHED', 'INTERRUPTED'}, 60)
    if st == 'CONFIGURED':
        api('POST', f'api/runner/{mid}')
        st = wait_status(mid, {'WAITING', 'FINISHED', 'INTERRUPTED'}, 60)
    rec = drive(dep, mid, module, pw) if st == 'WAITING' else {'visits': []}
    final = wait_status(mid, {'FINISHED', 'INTERRUPTED'}, 90 if '30seconds' in module else 8)   # that module pauses 30 s while WAITING
    if final == 'RUNNING':                             # e.g. oidcc-codereuse-30seconds sleeps 30 s by itself
        final = wait_status(mid, {'FINISHED', 'INTERRUPTED', 'WAITING'}, 90)
    stopped = False
    if final not in ('FINISHED', 'INTERRUPTED'):
        stopped = final                                # e.g. WAITING: the OP showed an error page and did not redirect
        S.delete(SUITE + f'api/runner/{mid}', timeout=60)
        wait_status(mid, {'FINISHED', 'INTERRUPTED'}, 30)
    i = info(mid); log = api('GET', f'api/log/{mid}')
    json.dump(i, open(os.path.join(outdir, 'info.json'), 'w'), indent=1)
    json.dump(log, open(os.path.join(outdir, 'log.json'), 'w'), indent=1)
    json.dump({'module_id': mid, 'status_before_stop': stopped, 'browser': rec}, open(os.path.join(outdir, 'driver.json'), 'w'), indent=1)
    verdict = f'{stopped} (stopped)' if stopped else f"{i.get('status')}/{i.get('result')}"
    return {'module': module, 'module_id': mid, 'status': i.get('status'), 'result': i.get('result'), 'verdict': verdict}


def plan_config(dep, alias):
    e = dep.endpoints()
    if e.get('metadata'):
        server = {'discoveryUrl': e['metadata']}
    else:
        server = {'issuer': e['issuer'], 'authorization_endpoint': e['authorization_endpoint'], 'token_endpoint': e['token_endpoint'],
                  'jwks_uri': e.get('jwks_uri', ''), 'userinfo_endpoint': e.get('userinfo_endpoint', e['issuer'] + '/userinfo')}
    c, c2 = dep.client, getattr(dep, 'alt', None) or dep.client
    return {'alias': alias, 'description': alias, 'server': server,
            'client': {'client_id': c['ClientId'], 'client_secret': c.get('ClientSecret', ''), 'scope': c.get('Scope', 'openid')},
            'client2': {'client_id': c2['ClientId'], 'client_secret': c2.get('ClientSecret', ''), 'scope': c2.get('Scope', 'openid')},
            'client_secret_post': {'client_id': c['ClientId'], 'client_secret': c.get('ClientSecret', '')}}


def run_plan(dep, name, rel, plan, variant, modules, pw):
    alias = f'{name}-{rel}'.replace('.', '_').lower()
    cfg = plan_config(dep, alias)
    p = api('POST', 'api/plan', params={'planName': plan, 'variant': json.dumps(variant)}, json=cfg)
    base = os.path.join(OUT, f'{name}-{rel}', plan); os.makedirs(base, exist_ok=True)
    rows = []
    for m in p['modules']:
        mod = m['testModule']
        if modules and mod not in modules: continue
        if os.environ.get('OIDF_ONLY') and mod not in os.environ['OIDF_ONLY'].split(','): continue
        try:
            row = run_module(dep, p['id'], mod, m.get('variant', {}), os.path.join(base, mod + ('-' + m['variant']['response_type'].replace(' ', '_') if (m.get('variant') or {}).get('response_type') else '')), pw)
            row['variant'] = m.get('variant')
        except Exception as e:
            row = {'module': mod, 'verdict': 'HARNESS ERROR ' + repr(e)[:200]}
        print(name, rel, plan, json.dumps(row), flush=True)
        rows.append(row)
    sf = os.path.join(base, 'summary.json')
    if os.environ.get('OIDF_ONLY') and os.path.exists(sf):      # a rerun of some modules replaces their rows only
        old = json.load(open(sf)); redone = {r['module'] for r in rows}
        rows = [r for r in old['rows'] if r['module'] not in redone] + [dict(r, rerun=True) for r in rows]
    json.dump({'plan_id': p['id'], 'plan': plan, 'variant': variant, 'config': cfg, 'rows': rows}, open(sf, 'w'), indent=1)
    return rows


def run_release(name, rel):
    dep = getattr(D, name)(rel)
    d = os.path.join(OUT, f'{name}-{rel}'); os.makedirs(d, exist_ok=True)
    alias = f'{name}-{rel}'.replace('.', '_').lower()
    dep.up(d, [D.oidf_cb(alias)] + getattr(dep, 'extra_redirects', []))
    try:
        auth = getattr(dep, 'oidf_client_auth', 'client_secret_basic')
        sm = 'discovery' if dep.endpoints().get('metadata') else 'static'
        with sync_playwright() as pw:
            plans = os.environ.get('OIDF_PLANS', 'basic,extra,implicit').split(',')
            if 'basic' in plans: run_plan(dep, name, rel, 'oidcc-basic-certification-test-plan',
                     {'server_metadata': sm, 'client_registration': 'static_client'}, getattr(dep, 'oidf_modules', None), pw)
            if getattr(dep, 'oidf_modules', None): return       # not an OpenID Provider: only the evidence modules
            if 'extra' in plans: run_plan(dep, name, rel, 'oidcc-test-plan',
                     {'client_auth_type': auth, 'response_type': 'code', 'response_mode': 'default', 'client_registration': 'static_client'},
                     EXTRA_MODULES, pw)
            if getattr(dep, 'implicit', False) and 'implicit' in plans:
                run_plan(dep, name, rel, 'oidcc-implicit-certification-test-plan',
                         {'server_metadata': sm, 'client_registration': 'static_client'}, IMPLICIT_MODULES, pw)
    finally:
        dep.down()


if __name__ == '__main__':
    a = sys.argv[1:]
    for rel in a[1:]:
        run_release(a[0], rel)
