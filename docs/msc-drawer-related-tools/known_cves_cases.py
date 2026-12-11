"""The four OIDC Client libraries of the known-CVE evaluation (../msc-drawer-known-cves), as cases of moscan_eval.py and
professos_eval.py: fastapi-sso 0.18.0/0.19.0 (CVE-2025-14546), Authlib 1.6.5/1.6.6 (CVE-2025-68158), better-auth 1.6.1/
1.6.2 with the state in a cookie (CVE-2026-67335, configuration 'fixed' of ba_eval.py) and python-social-auth (social-auth-
core) 6.1.1/6.2.0 (CVE-2026-115910). The Clients are those of that harness, with the same Keycloak client ids and
redirect URIs; the OpenID Provider is the one in runner.ISSUER / runner.DISCOVERY at start time (Keycloak for MoScan,
PrOfESSOS's OP for PrOfESSOS). Additions, for these runs only (as MSC_SHOW_USER for the screening Clients): a page that
names the logged-in account (known-cves-show/: fastapi-sso and Authlib; social-auth already has /me/, better-auth '/').
better-auth: with Keycloak, better-auth/app-fixed/app.mjs unchanged (fixed Keycloak endpoints); with PrOfESSOS, whose
endpoints are not Keycloak's, the variant of the OIDF run (../msc-drawer-third-party-oidf/clients/better-auth/app.mjs:
endpoints from discovery, client_secret_basic, scope email). Images msc-ba-fixed:<release> (app-fixed/Dockerfile) or,
when they are not present, node:24-bookworm with better-auth installed in a scratch directory (BA_MODULES)."""
import json, os, subprocess, sys, time, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__)); KC = os.path.join(HERE, '..', 'msc-drawer-known-cves')
SHOW = os.path.join(HERE, 'known-cves-show')
sys.path.insert(0, os.path.join(HERE, '..', 'msc-drawer-unseen', 'evaluation'))
import runner as R
SECRET = R.setup_realm.ENV['RP_CLIENT_SECRET']
# ports, for parallel lanes: the Client's port (RT_PORT) and the Logger's user-agent and back-channel listeners (RT_LOGGER)
PORT = int(os.environ.get('RT_PORT', '5050'))
UA_PORT, BC_PORT = (int(x) for x in os.environ.get('RT_LOGGER', '8081,8082').split(','))
OP_PORTS = os.environ.get('PROFESSOS_OP_PORTS', '8701 8702')
PROXY = {'HTTP_PROXY': f'http://127.0.0.1:{BC_PORT}', 'http_proxy': f'http://127.0.0.1:{BC_PORT}', 'NO_PROXY': '', 'no_proxy': ''}
BASE = f'http://localhost:{PORT}'
BA_MODULES = os.environ.get('BA_MODULES')   # dir with <release>/node_modules (used when the msc-ba-fixed images are absent)


class Containers:
    def __init__(self, *names): self.names = names
    def terminate(self):
        for n in self.names: subprocess.run(['docker', 'rm', '-f', '-v', n], capture_output=True)


def fastapi_sso(rel, d):
    venv = {'0.18.0': '.venv-fastapisso-018', '0.19.0': '.venv-fastapisso-019'}[rel]
    disc = json.load(urllib.request.urlopen(R.DISCOVERY, timeout=30))
    env = dict(os.environ, **PROXY, AUTH_URL=disc['authorization_endpoint'], TOKEN_URL=disc['token_endpoint'], USERINFO_URL=disc['userinfo_endpoint'],
               CLIENT_ID='msc-rp', CLIENT_SECRET=SECRET, REDIRECT_URI=BASE + '/cb')
    return subprocess.Popen([os.path.join(KC, venv, 'bin', 'python'), '-m', 'uvicorn', 'fastapi_sso_show:app', '--host', '127.0.0.1', '--port', str(PORT)],
                            cwd=SHOW, env=env, stdout=open(os.path.join(d, 'client.out'), 'w'), stderr=subprocess.STDOUT)


def authlib(rel, d):
    venv = {'1.6.5': '.venv-authlib-165', '1.6.6': '.venv-authlib-166'}[rel]
    env = dict(os.environ, **PROXY, OIDC_DISCOVERY=R.DISCOVERY, CLIENT_ID='msc-rp', CLIENT_SECRET=SECRET, REDIRECT_URI=BASE + '/cb')
    return subprocess.Popen([os.path.join(KC, venv, 'bin', 'python'), '-c', f'import authlib_show as a; a.app.run(host="127.0.0.1", port={PORT}, threaded=True)'],
                            cwd=SHOW, env=env, stdout=open(os.path.join(d, 'client.out'), 'w'), stderr=subprocess.STDOUT)


def social_auth(rel, d):
    venv = {'6.1.1': '.venv-socialauth-611', '6.2.0': '.venv-socialauth-620'}[rel]
    py = os.path.join(KC, venv, 'bin', 'python'); cwd = os.path.join(KC, 'clients', 'social_auth_django')
    db = os.path.join(d, 'client-db.sqlite3')
    if os.path.exists(db): os.remove(db)
    env = dict(os.environ, **PROXY, DJANGO_DB=db, CLIENT_ID='msc-rp-django', CLIENT_SECRET=SECRET, OIDC_ENDPOINT=R.ISSUER.rstrip('/'),
               SECRET_KEY=os.urandom(24).hex(), PYTHONDONTWRITEBYTECODE='1')
    log = open(os.path.join(d, 'client.out'), 'w')
    subprocess.run([py, 'manage.py', 'migrate', '--noinput'], cwd=cwd, env=env, stdout=subprocess.DEVNULL, stderr=log, check=True)
    return subprocess.Popen([py, 'manage.py', 'runserver', f'127.0.0.1:{PORT}', '--noreload'], cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT)


def better_auth(rel, d, keycloak):
    """socat container (holds the network namespace, publishes 5050) forwarding the container's localhost:8080 (Keycloak)
    or localhost:8701/8702 (PrOfESSOS) to the Logger's back-channel listener 8082, which reads the Host header."""
    NET, APP = f'msc-ba-net-{PORT}', f'msc-ba-app-{PORT}'
    Containers(APP, NET).terminate()
    ports = '8080' if keycloak else OP_PORTS
    subprocess.run(['docker', 'run', '-d', '--name', NET, '-p', f'127.0.0.1:{PORT}:{PORT}', '--entrypoint', 'sh', 'alpine/socat', '-c',
                    f'for p in {ports}; do socat TCP-LISTEN:$p,fork,reuseaddr,bind=127.0.0.1 TCP:host.docker.internal:{BC_PORT} & done; wait'],
                   check=True, capture_output=True)
    app = os.path.join(KC, 'better-auth', 'app-fixed', 'app.mjs') if keycloak else \
        os.path.join(HERE, '..', 'msc-drawer-third-party-oidf', 'clients', 'better-auth', 'app.mjs')
    if PORT != 5050:   # the application's own address (baseURL, listener) on the lane's port; nothing else changes
        src = open(app).read().replace('localhost:5050', f'localhost:{PORT}').replace('127.0.0.1:5050', f'127.0.0.1:{PORT}').replace('server.listen(5050', f'server.listen({PORT}')
        app = os.path.join(d, 'app.mjs'); open(app, 'w').write(src)
    env = {'CLIENT_ID': 'msc-ba', 'CLIENT_SECRET': SECRET, 'SECRET': os.urandom(32).hex()}
    if keycloak: env['OIDC'] = 'http://localhost:8080/realms/msc-study/protocol/openid-connect'
    else: env['OIDC_DISCOVERY'] = R.DISCOVERY
    a = ['docker', 'run', '-d', '--name', APP, '--network', 'container:' + NET]
    for k, v in env.items(): a += ['-e', f'{k}={v}']
    img = f'msc-ba-fixed:{rel}'
    if subprocess.run(['docker', 'image', 'inspect', img], capture_output=True).returncode == 0:
        a += ['-v', app + ':/app/app.mjs:ro', img]
    else:   # same app on node:24-bookworm, better-auth at <rel> installed in BA_MODULES/<rel>
        a += ['-v', app + ':/app/app.mjs:ro', '-v', os.path.join(BA_MODULES, rel, 'node_modules') + ':/app/node_modules:ro',
              '-v', os.path.join(BA_MODULES, rel, 'package.json') + ':/app/package.json:ro', '-w', '/app', 'node:24-bookworm', 'node', 'app.mjs']
    subprocess.run(a, check=True, capture_output=True)
    return Containers(APP, NET)


# name: releases, Keycloak client id, redirect URI, login URL, callback path, final page (after the login), start
CASES = {
    'fastapi-sso': dict(releases=['0.18.0', '0.19.0'], cid='msc-rp', redirect=BASE + '/cb', login=BASE + '/login',
                        cb='/cb', final=BASE + '/app', start=fastapi_sso),
    'authlib-csrf': dict(releases=['1.6.5', '1.6.6'], cid='msc-rp', redirect=BASE + '/cb', login=BASE + '/login',
                         cb='/cb', final=BASE + '/app', start=authlib),
    'better-auth': dict(releases=['1.6.1', '1.6.2'], cid='msc-ba', redirect=BASE + '/api/auth/oauth2/callback/kc',
                        login=BASE + '/login', cb='/api/auth/oauth2/callback/kc', final=BASE + '/',
                        start=lambda rel, d: better_auth(rel, d, R.ISSUER.startswith('http://localhost:8080/'))),
    'social-auth': dict(releases=['6.1.1', '6.2.0'], cid='msc-rp-django', redirect=BASE + '/complete/oidc-kc/',
                        login=BASE + '/begin/oidc-kc/', cb='/complete/oidc-kc/', final=BASE + '/me/', start=social_auth),
}
