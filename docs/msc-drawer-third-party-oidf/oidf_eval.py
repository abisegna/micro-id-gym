"""Runs the OpenID Foundation conformance suite (Basic RP certification plan) against the affected and the
fixed release of the OIDC Client libraries of the known-CVE evaluation. See README.md.

For each client x release one test plan is created (alias = <client>-<release>, so the suite's issuer is
https://oidf.localhost:8443/test/a/<alias>/). For each module of the plan: the module is created, a fresh
Client process is started against the suite's issuer, a login is driven with plain HTTP (the suite's
authorization endpoint answers without a login page), the harness waits for the module to finish, and the
suite's own result (/api/info) and log (/api/log) are saved under results/<alias>/.

Usage: python oidf_eval.py [--smoke CLIENT RELEASE] [--only CLIENT]
  SUITE (default https://oidf.localhost:8443/), SUITE_CA (CA file the Clients trust).
"""
import json, os, subprocess, sys, time
import requests

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..')); import msc_test_env as T   # MSC_TEST_SECRET
CVES = os.path.join(HERE, '..', 'msc-drawer-known-cves')
SUITE = os.environ.get('SUITE', 'https://oidf.localhost:8443/')
CA = os.environ['SUITE_CA']
PLAN = 'oidcc-client-basic-certification-test-plan'
PLAN_VARIANT = {'client_registration': 'static_client', 'request_type': 'plain_http_request'}
CLIENT_ID = 'midg-oidf-rp'
CLIENT_SECRET = T.secret()   # test value from the environment, used only against the local suite
WAIT_TIMEOUT = 10
PORT = 5050

CLIENTS = {
    'fastapi-sso': {
        'releases': {'0.18.0': '.venv-fastapisso-018', '0.19.0': '.venv-fastapisso-019'},
        'login': '/login', 'redirect': f'http://localhost:{PORT}/cb',
    },
    'authlib': {
        'releases': {'1.6.5': '.venv-authlib-165', '1.6.6': '.venv-authlib-166'},
        'login': '/login', 'redirect': f'http://localhost:{PORT}/cb',
    },
    # Secondary configuration (see README): the same Authlib Client, with JWKS_FILTER=1, which drops from
    # the fetched JWK Set the keys that Authlib cannot import, so that the ID Token can be verified at all.
    'authlib-jwksfilter': {
        'releases': {'1.6.5': '.venv-authlib-165', '1.6.6': '.venv-authlib-166'},
        'login': '/login', 'redirect': f'http://localhost:{PORT}/cb',
    },
    'social-core': {
        'releases': {'6.1.1': '.venv-socialauth-611', '6.2.0': '.venv-socialauth-620'},
        'login': '/begin/oidc-kc/', 'redirect': f'http://localhost:{PORT}/complete/oidc-kc/',
    },
    # Addendum (README): Node service, run in the images of the third configuration of the known-CVE harness
    # (msc-ba-fixed:<release>, better-auth installed at that release) with clients/better-auth/app.mjs mounted,
    # on the suite's Docker network so that oidf.localhost reaches the suite's nginx.
    'better-auth': {
        'releases': {'1.6.1': 'msc-ba-fixed:1.6.1', '1.6.2': 'msc-ba-fixed:1.6.2'},
        'login': '/login', 'redirect': f'http://localhost:{PORT}/api/auth/oauth2/callback/kc',
    },
}
BA_CONTAINER = 'oidf-better-auth'
BA_NETWORK = os.environ.get('BA_NETWORK', 'oidfsuite_default')

S = requests.Session()
S.verify = CA


def api(method, path, **kw):
    r = S.request(method, SUITE + path, timeout=60, **kw)
    r.raise_for_status()
    return r.json() if r.content else None


def status(mid):
    return api('GET', f'api/info/{mid}').get('status')


def wait_status(mid, wanted, timeout):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            st = status(mid)
        except requests.HTTPError:          # a finished module is no longer in the runner
            st = api('GET', f'api/info/{mid}').get('status')
        if st in wanted:
            return st
        time.sleep(0.5)
    return st


def kill_port(client=None):
    if client == 'better-auth':      # the port is held by Docker: remove our container, never kill the port owner
        subprocess.run(['docker', 'rm', '-f', BA_CONTAINER], capture_output=True)
        return
    out = subprocess.run(['lsof', '-ti', f'tcp:{PORT}', '-sTCP:LISTEN'], capture_output=True, text=True).stdout
    for p in out.split():
        subprocess.run(['kill', p])


def wait_port():
    for _ in range(80):
        try:
            requests.get(f'http://127.0.0.1:{PORT}/', timeout=2)
            return True
        except Exception:
            time.sleep(0.25)
    return False


def start_client(client, venv, issuer, disc, outdir):
    py = os.path.join(CVES, venv, 'bin', 'python')
    env = dict(os.environ, CLIENT_ID=CLIENT_ID, CLIENT_SECRET=CLIENT_SECRET, REDIRECT_URI=CLIENTS[client]['redirect'],
               REQUESTS_CA_BUNDLE=CA, SSL_CERT_FILE=CA, PYTHONDONTWRITEBYTECODE='1')
    for k in ('HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy'):
        env.pop(k, None)
    env['NO_PROXY'] = '*'
    log = open(os.path.join(outdir, 'client.log'), 'w')
    if client == 'better-auth':
        cmd = ['docker', 'run', '--rm', '--init', '--name', BA_CONTAINER, '--network', BA_NETWORK,
               '-p', f'127.0.0.1:{PORT}:{PORT}', '-v', f'{os.path.abspath(CA)}:/suite-ca.crt:ro',
               '-v', f'{os.path.join(HERE, "clients", "better-auth", "app.mjs")}:/app/app.mjs:ro',
               '-e', 'NODE_EXTRA_CA_CERTS=/suite-ca.crt', '-e', f'OIDC_DISCOVERY={issuer}.well-known/openid-configuration',
               '-e', f'CLIENT_ID={CLIENT_ID}', '-e', f'CLIENT_SECRET={CLIENT_SECRET}', '-e', f'SECRET={T.secret()}', venv]
        p = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
        if not wait_port():
            raise RuntimeError('client did not start')
        return p
    if client == 'fastapi-sso':
        env.update(AUTH_URL=disc['authorization_endpoint'], TOKEN_URL=disc['token_endpoint'],
                   USERINFO_URL=disc['userinfo_endpoint'])
        cmd = [py, '-m', 'uvicorn', 'fastapi_sso_client:app', '--host', '127.0.0.1', '--port', str(PORT)]
        cwd = os.path.join(CVES, 'clients')
    elif client.startswith('authlib'):
        if client == 'authlib-jwksfilter':
            env['JWKS_FILTER'] = '1'
        env['OIDC_DISCOVERY'] = issuer + '.well-known/openid-configuration'
        cmd = [py, '-c', f'import authlib_userinfo_client as c; c.app.run(host="127.0.0.1", port={PORT})']
        cwd = os.path.join(HERE, 'clients')
    else:
        env['OIDC_ENDPOINT'] = issuer.rstrip('/')
        env['DJANGO_DB'] = os.path.join(outdir, 'client-db.sqlite3')
        cwd = os.path.join(CVES, 'clients', 'social_auth_django')
        subprocess.run([py, 'manage.py', 'migrate', '--noinput'], cwd=cwd, env=env, stdout=subprocess.DEVNULL,
                       stderr=log, check=True)
        cmd = [py, 'manage.py', 'runserver', f'127.0.0.1:{PORT}', '--noreload']
    p = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT)
    if not wait_port():
        raise RuntimeError('client did not start')
    return p


def drive_login(client):
    """A browser stand-in: follow the redirects from the Client's login to the suite and back."""
    b = requests.Session()
    b.verify = CA
    hops = []
    url = f'http://localhost:{PORT}' + CLIENTS[client]['login']
    for _ in range(10):
        try:
            r = b.get(url, allow_redirects=False, timeout=60)
        except Exception as e:
            hops.append({'url': url.split('?')[0], 'error': type(e).__name__})
            break
        hops.append({'url': url.split('?')[0], 'status': r.status_code})
        loc = r.headers.get('Location')
        if r.is_redirect and loc:
            url = requests.compat.urljoin(url, loc)
            continue
        hops[-1]['body'] = r.text[:300]
        break
    return hops


def run_module(client, release, venv, plan_id, module, variant, outdir):
    os.makedirs(outdir, exist_ok=True)
    created = api('POST', 'api/runner', params={'test': module, 'plan': plan_id, 'variant': json.dumps(variant)})
    mid = created['id']
    st = wait_status(mid, {'CONFIGURED', 'WAITING', 'FINISHED'}, 60)
    if st == 'CONFIGURED':
        api('POST', f'api/runner/{mid}')
        st = wait_status(mid, {'WAITING', 'FINISHED'}, 60)
    exposed = api('GET', f'api/runner/{mid}').get('exposed', {})
    issuer = exposed.get('issuer')
    disc = S.get(exposed.get('discoveryUrl'), timeout=30).json()
    kill_port(client)
    p = start_client(client, venv, issuer, disc, outdir)
    try:
        hops = drive_login(client)
        final = wait_status(mid, {'FINISHED', 'INTERRUPTED'}, WAIT_TIMEOUT + 50)
        if final not in ('FINISHED', 'INTERRUPTED'):
            # the Client never made the request that ends the module; stop it so the alias is freed
            S.delete(SUITE + f'api/runner/{mid}', timeout=60)
            wait_status(mid, {'FINISHED', 'INTERRUPTED'}, 30)
    finally:
        p.terminate()
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            p.kill()
        kill_port(client)
    info = api('GET', f'api/info/{mid}')
    log = api('GET', f'api/log/{mid}')
    json.dump(info, open(os.path.join(outdir, 'info.json'), 'w'), indent=1)
    json.dump(log, open(os.path.join(outdir, 'log.json'), 'w'), indent=1)
    json.dump({'module_id': mid, 'final_status': final, 'browser_hops': hops}, open(os.path.join(outdir, 'driver.json'), 'w'), indent=1)
    db = os.path.join(outdir, 'client-db.sqlite3')
    if os.path.exists(db):
        os.remove(db)
    return {'client': client, 'release': release, 'module': module, 'module_id': mid,
            'status': info.get('status'), 'result': info.get('result'),
            'browser_final': hops[-1] if hops else None}


def run_plan(client, release, only_modules=None):
    venv = CLIENTS[client]['releases'][release]
    alias = f'{client}-{release}'.replace('.', '_')
    config = {'alias': alias, 'description': f'{client} {release}', 'waitTimeoutSeconds': WAIT_TIMEOUT,
              'client': {'client_id': CLIENT_ID, 'client_secret': CLIENT_SECRET,
                         'redirect_uri': CLIENTS[client]['redirect']}}
    plan = api('POST', 'api/plan', params={'planName': PLAN, 'variant': json.dumps(PLAN_VARIANT)}, json=config)
    plan_id = plan['id']
    base = os.path.join(os.environ.get('RESULTS_DIR', os.path.join(HERE, 'results')), alias)
    os.makedirs(base, exist_ok=True)
    rows = []
    for m in plan['modules']:
        name = m['testModule']
        if only_modules and name not in only_modules:
            continue
        row = run_module(client, release, venv, plan_id, name, m.get('variant', {}), os.path.join(base, name))
        print(json.dumps(row), flush=True)
        rows.append(row)
    try:
        r = S.get(SUITE + f'api/plan/exportJson/{plan_id}', timeout=120)
        if r.ok:
            open(os.path.join(base, 'plan-export.zip'), 'wb').write(r.content)
    except Exception:
        pass
    json.dump({'plan_id': plan_id, 'plan': PLAN, 'variant': PLAN_VARIANT, 'config': config, 'rows': rows},
              open(os.path.join(base, 'summary.json'), 'w'), indent=1)
    return rows


if __name__ == '__main__':
    a = sys.argv[1:]
    if a and a[0] == '--smoke':
        print(run_plan(a[1], a[2], only_modules={'oidcc-client-test'}))
        sys.exit()
    todo = [a[1]] if a and a[0] == '--only' else list(CLIENTS)
    allrows = []
    for c in todo:
        for rel in CLIENTS[c]['releases']:
            allrows += run_plan(c, rel)
    json.dump(allrows, open(os.path.join(HERE, 'results', f'all-{"-".join(todo)}.json'), 'w'), indent=1)
