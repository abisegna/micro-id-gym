"""SSO-Monitor (RUB-NDS, commit in UPSTREAM-COMMIT) on the affected and the fixed release of Client cases.
Every analyser of the worker (worker/cli.py: landscape_analysis, login_trace_analysis, wildcard_receiver_analysis,
privacy_analysis) is run once per release, each in a new worker container, with the same configuration.
The worker image is built from the unmodified upstream tree; the adaptation for Keycloak (KEYCLOAK.diff: one IdP rule,
one auto-consent callback) is mounted over the two files. A socat container holds the network namespace of the worker
and forwards its localhost ports (Keycloak 8080, the Client, the front site) to the host, so that the URLs the browser
of the worker sees are those of the deployment (http://localhost:...).
Environment: SSOMON_DIR (directory with repo/ = upstream clone, adapt/, runs/), BA_MODULES (better-auth releases),
MSC_DOCS (the docs/ directory, when this file is not run from docs/msc-drawer-related-tools/sso-monitor/).
Nothing is overwritten: each call writes runs/<case>-<release>/attempt-<n>/.
Usage: ssomon_eval.py CASE [RELEASE ...]"""
import json, os, subprocess, sys, time, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__))
DOCS = os.environ.get('MSC_DOCS') or os.path.abspath(os.path.join(HERE, '..', '..'))
sys.path.insert(0, os.path.join(DOCS, 'msc-drawer-unseen', 'evaluation')); sys.path.insert(0, os.path.join(DOCS, 'msc-drawer-related-tools'))
import runner as R
D = os.environ['SSOMON_DIR']; REPO = os.path.join(D, 'repo'); ADAPT = os.path.join(D, 'adapt'); RUNS = os.path.join(D, 'runs')
LANE = int(os.environ.get('SSOMON_LANE', '0'))     # a second lane (other ports, own socat container) runs another case in parallel
IMAGE = 'ssomon-worker:57ae698'; NET = 'ssomon-net' + (str(LANE) if LANE else '')
FRONT, CPORT, MMPORT, VPORT = 9210 + LANE, 9250 + LANE, 9260 + LANE, 9270 + LANE
CID = 'msc-ssomon'; SECRET = R.setup_realm.ENV['RP_CLIENT_SECRET']
USER, PW = R.setup_realm.ENV['TEST_USER'], R.setup_realm.ENV['TEST_USER_PASSWORD']
KC = os.path.join(DOCS, 'msc-drawer-known-cves'); UNSEEN = os.path.join(DOCS, 'msc-drawer-unseen'); RT = os.path.join(DOCS, 'msc-drawer-related-tools')
BASE = f'http://localhost:{CPORT}'
ANALYSES = ['landscape_analysis', 'login_trace_analysis', 'wildcard_receiver_analysis', 'privacy_analysis']


class Containers:
    def __init__(self, *names): self.names = names
    def terminate(self): subprocess.run(['docker', 'rm', '-f', '-v', *self.names], capture_output=True)


def py(venv, args, cwd, env, d):
    e = dict(os.environ, CLIENT_ID=CID, CLIENT_SECRET=SECRET, MSC_SHOW_USER='1', **env)
    for k in ('HTTP_PROXY', 'http_proxy', 'HTTPS_PROXY', 'https_proxy'): e.pop(k, None)
    return subprocess.Popen([os.path.join(KC, venv, 'bin', 'python')] + args, cwd=cwd, env=e, stdout=open(os.path.join(d, 'client.out'), 'w'), stderr=subprocess.STDOUT)


def fastapi_sso(rel, d):
    disc = json.load(urllib.request.urlopen(R.DISCOVERY, timeout=30))
    return py({'0.18.0': '.venv-fastapisso-018', '0.19.0': '.venv-fastapisso-019'}[rel], ['-m', 'uvicorn', 'fastapi_sso_show:app', '--host', '127.0.0.1', '--port', str(CPORT)],
              os.path.join(RT, 'known-cves-show'), dict(AUTH_URL=disc['authorization_endpoint'], TOKEN_URL=disc['token_endpoint'], USERINFO_URL=disc['userinfo_endpoint'], REDIRECT_URI=BASE + '/cb'), d)


def authlib(rel, d):
    return py({'1.6.5': '.venv-authlib-165', '1.6.6': '.venv-authlib-166'}[rel], ['-c', f'import authlib_show as a; a.app.run(host="127.0.0.1", port={CPORT}, threaded=True)'],
              os.path.join(RT, 'known-cves-show'), dict(OIDC_DISCOVERY=R.DISCOVERY, REDIRECT_URI=BASE + '/cb'), d)


def fastapi_users(rel, d):
    return py({'15.0.1': '.venv-fastapiusers-1501', '15.0.2': '.venv-fastapiusers-1502'}[rel], ['-m', 'uvicorn', 'fastapi_users_client:app', '--host', '127.0.0.1', '--port', str(CPORT)],
              os.path.join(UNSEEN, 'clients'), dict(OIDC_DISCOVERY=R.DISCOVERY, REDIRECT_URI=BASE + '/callback', DB=os.path.join(d, 'users.db')), d)


def better_auth(rel, d):
    """As known_cves_cases.better_auth (state in a cookie, app-fixed/app.mjs), on CPORT, back-channel straight to Keycloak."""
    net, app = f'ssomon-ba-net-{CPORT}', f'ssomon-ba-app-{CPORT}'; Containers(app, net).terminate()
    subprocess.run(['docker', 'run', '-d', '--name', net, '-p', f'127.0.0.1:{CPORT}:{CPORT}', '--entrypoint', 'sh', 'alpine/socat', '-c',
                    'socat TCP-LISTEN:8080,fork,reuseaddr,bind=127.0.0.1 TCP:host.docker.internal:8080'], check=True, capture_output=True)
    src = open(os.path.join(KC, 'better-auth', 'app-fixed', 'app.mjs')).read().replace('localhost:5050', f'localhost:{CPORT}').replace('127.0.0.1:5050', f'127.0.0.1:{CPORT}').replace('server.listen(5050', f'server.listen({CPORT}')
    appf = os.path.join(d, 'app.mjs'); open(appf, 'w').write(src)
    bm = os.path.join(os.environ['BA_MODULES'], rel)
    a = ['docker', 'run', '-d', '--name', app, '--network', 'container:' + net, '-e', f'CLIENT_ID={CID}', '-e', f'CLIENT_SECRET={SECRET}', '-e', 'SECRET=' + os.urandom(32).hex(),
         '-e', 'OIDC=http://localhost:8080/realms/msc-study/protocol/openid-connect', '-v', appf + ':/app/app.mjs:ro', '-v', os.path.join(bm, 'node_modules') + ':/app/node_modules:ro',
         '-v', os.path.join(bm, 'package.json') + ':/app/package.json:ro', '-w', '/app', 'node:24-bookworm', 'node', 'app.mjs']
    subprocess.run(a, check=True, capture_output=True)
    return Containers(app, net)


def mattermost(rel, d):
    import mattermost_case as M
    return M.start(rel, d, MMPORT, R.ISSUER, CID, 8080, SECRET)   # back-channel: host.docker.internal:8080 (Keycloak)


def vikunja(rel, d):
    """As vikunja_eval.start (unchanged images, clients/vikunja/config.yml.tmpl), on VPORT, own Keycloak Client, back-channel straight to Keycloak."""
    import secrets
    t = open(os.path.join(UNSEEN, 'clients', 'vikunja', 'config.yml.tmpl')).read()
    t = t.replace('__JWT__', secrets.token_hex(16)).replace('__SECRET__', SECRET).replace('localhost:5090', f'localhost:{VPORT}').replace('msc-unseen-vikunja', CID)
    open(os.path.join(d, 'vikunja-config.yml'), 'w').write(t)
    net, app = f'ssomon-vk-net-{VPORT}', f'ssomon-vk-app-{VPORT}'; Containers(app, net).terminate()
    subprocess.run(['docker', 'run', '-d', '--name', net, '-p', f'127.0.0.1:{VPORT}:3456', 'alpine/socat', 'TCP-LISTEN:8080,fork,reuseaddr', 'TCP:host.docker.internal:8080'], check=True, capture_output=True)
    subprocess.run(['docker', 'run', '-d', '--name', app, '--network', 'container:' + net, '--tmpfs', '/tmp:mode=1777', '--tmpfs', '/db:mode=1777',
                    '-v', os.path.join(d, 'vikunja-config.yml') + ':/app/vikunja/config.yml:ro', f'vikunja/vikunja:{rel}'], check=True, capture_output=True)
    for _ in range(60):
        try:
            if json.load(urllib.request.urlopen(f'http://localhost:{VPORT}/api/v1/info', timeout=3)).get('version'): break
        except Exception: pass
        time.sleep(1)
    return Containers(app, net)


# case: releases, start, port of the Client, front site target (None: the Client's own login page is analysed)
CASES = {
    'fastapi-sso': dict(releases=['0.18.0', '0.19.0'], start=fastapi_sso, port=CPORT, front=BASE + '/login'),
    'authlib-csrf': dict(releases=['1.6.5', '1.6.6'], start=authlib, port=CPORT, front=BASE + '/login'),
    'better-auth': dict(releases=['1.6.1', '1.6.2'], start=better_auth, port=CPORT, front=BASE + '/login'),
    'fastapi-users': dict(releases=['15.0.1', '15.0.2'], start=fastapi_users, port=CPORT, front=BASE + '/login'),
    'mattermost': dict(releases=['11.0.3', '11.0.4'], start=mattermost, port=MMPORT, front=None),
    # Mattermost again behind the front site (its button links to Mattermost's OpenID login endpoint), after the run on its own pages
    'mattermost-front': dict(releases=['11.0.3', '11.0.4'], start=mattermost, port=MMPORT, front=f'http://localhost:{MMPORT}/oauth/openid/login'),
    'vikunja': dict(releases=['2.3.0', '2.4.0'], start=vikunja, port=VPORT, front=None),
}
REDIRECTS = [BASE + '/cb', BASE + '/callback', BASE + '/api/auth/oauth2/callback/kc', f'http://localhost:{MMPORT}/signup/openid/complete', f'http://localhost:{VPORT}/auth/openid/keycloak']


def add_redirects():
    """The Keycloak Client of these runs (msc-ssomon, created by ensure_client) gets this lane's redirect URIs."""
    tok = R.setup_realm.admin(); cl = R.setup_realm.call('GET', f'/admin/realms/msc-study/clients?clientId={CID}', token=tok)[1][0]
    new = [u for u in REDIRECTS if u not in cl['redirectUris']]
    if new:
        cl['redirectUris'] += new; R.setup_realm.call('PUT', f"/admin/realms/msc-study/clients/{cl['id']}", cl, tok)


def sidecar():
    if subprocess.run(['docker', 'inspect', NET], capture_output=True).returncode == 0: return
    ports = ' '.join(str(p) for p in (8080, FRONT, CPORT, MMPORT, VPORT))
    subprocess.run(['docker', 'run', '-d', '--name', NET, '--add-host', 'host.docker.internal:host-gateway', '--entrypoint', 'sh', 'alpine/socat', '-c',
                    f'for p in {ports}; do socat TCP-LISTEN:$p,fork,reuseaddr TCP:host.docker.internal:$p & done; wait'], check=True, capture_output=True)


def worker(analysis, domain, cfg, out):
    """One analyser in a new worker container (options of upstream's docker-compose.yml: init, ipc host, seccomp profile, tmpfs)."""
    os.makedirs(out, exist_ok=True); cf = os.path.join(out, 'config.in.json'); json.dump(cfg, open(cf, 'w'), indent=1)
    cmd = ['docker', 'run', '--rm', '--init', '--ipc=host', '--security-opt', 'seccomp=' + os.path.join(REPO, 'worker', 'seccomp_profile.json'),
           '--network', 'container:' + NET, '--tmpfs', '/tmpfs', '-e', 'TMP_PATH=/tmpfs',
           '-v', os.path.join(ADAPT, 'idp_rules.py') + ':/app/config/idp_rules.py:ro', '-v', os.path.join(ADAPT, 'auto_consent.py') + ':/app/modules/helper/auto_consent.py:ro',
           '-v', os.path.join(ADAPT, 'keycloak-logos') + ':/app/config/idp_patterns/100x100/keycloak:ro', '-v', out + ':/out', IMAGE,
           'xvfb-run', '-a', 'python', 'cli.py', '--out', '/out', analysis, '--domain', domain, '--config', '/out/config.in.json']
    t = time.time()
    try:
        r = subprocess.run(cmd, stdout=open(os.path.join(out, 'worker.log'), 'w'), stderr=subprocess.STDOUT, timeout=int(os.environ.get('SSOMON_TIMEOUT', '3600'))); rc = r.returncode
    except subprocess.TimeoutExpired:
        rc = 'timeout'
    json.dump({'analysis': analysis, 'domain': domain, 'exit': rc, 'seconds': round(time.time() - t, 1)}, open(os.path.join(out, 'run.json'), 'w'))
    p = os.path.join(out, 'result.json')
    return json.load(open(p)) if os.path.exists(p) else None


def landscape_config():
    c = json.load(open(os.path.join(REPO, 'worker', 'tests', 'landscape_analysis_default.json')))
    c['idp_config']['idp_scope'] = ['KEYCLOAK'] + c['idp_config']['idp_scope']     # the only change to upstream's default configuration
    return c


def one(case, rel):
    c = CASES[case]; base = os.path.join(RUNS, f'{case}-{rel}'); n = 1
    while os.path.exists(os.path.join(base, f'attempt-{n}')): n += 1
    d = os.path.join(base, f'attempt-{n}'); os.makedirs(d)
    R.ensure_client(CID, REDIRECTS); add_redirects(); sidecar()
    client = c['start'](rel, d); front = None
    ok = R.wait(c['port'], tries=400)
    if c['front']:
        front = subprocess.Popen([sys.executable, os.path.join(HERE, 'front.py'), str(FRONT), c['front']], stdout=open(os.path.join(d, 'front.out'), 'w'), stderr=subprocess.STDOUT)
        R.wait(FRONT)
    domain = f'localhost:{FRONT}' if c['front'] else f"localhost:{c['port']}"
    summary = dict(case=case, release=rel, attempt=n, domain=domain, client_ready=ok, analyses={})
    try:
        time.sleep(3)
        res = worker('landscape_analysis', domain, landscape_config(), os.path.join(d, 'landscape_analysis'))
        idps = [i for i in (res or {}).get('recognized_idps', []) if i.get('idp_name') == 'KEYCLOAK' and i.get('element_coordinates_x') is not None]
        summary['analyses']['landscape_analysis'] = 'result' if res else 'no result'
        if idps:
            i = idps[0]
            tc = json.load(open(os.path.join(REPO, 'worker', 'tests', 'login_trace_analysis_google_custom.json')))   # upstream's browser configuration
            tc.update(idp_name='KEYCLOAK', idp_integration=i.get('idp_integration', 'CUSTOM'), login_page_url=i['login_page_url'],
                      element_coordinates_x=i['element_coordinates_x'], element_coordinates_y=i['element_coordinates_y'],
                      element_width=i['element_width'], element_height=i['element_height'], idp_username=USER, idp_password=PW, idp_cookie_store='[]')
            for a in ANALYSES[1:]:
                r = worker(a, domain, tc, os.path.join(d, a)); summary['analyses'][a] = 'result' if r else 'no result'
        else:
            for a in ANALYSES[1:]: summary['analyses'][a] = 'not run: the landscape analysis recognised no Keycloak SSO button (these analysers take its coordinates)'
    finally:
        if front: front.terminate()
        client.terminate()
        if hasattr(client, 'wait'):
            try: client.wait(timeout=10)
            except Exception: client.kill()
        json.dump(summary, open(os.path.join(d, 'summary.json'), 'w'), indent=1); print(json.dumps(summary))


if __name__ == '__main__':
    case = sys.argv[1]
    for rel in (sys.argv[2:] or CASES[case]['releases']): one(case, rel)
