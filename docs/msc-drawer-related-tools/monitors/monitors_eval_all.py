"""Extension of monitors_eval.py to the remaining browser-side Client cases of the MSC Drawer population (RESULTS-all.md).

The harness (monitors_eval.py, its one(), scenarios, log format and run.json) is used unchanged: this module imports it,
adds case definitions to its CASES, and runs them through its one(). Clients that run in a container share the network
namespace of a socat container that forwards the container's localhost:8080 to the host's Keycloak (as the better-auth and
Vikunja cases of the unseen runs do), so the Clients reach the same Keycloak as on the host and no MSC Logger is involved.
Ports: the Client on RT_PORT (10400 here), the Bulwark shim on SHIM_PORT (10401); both inside 10400-10499.

Usage: MONITORS_SCRATCH=<dir> <python with playwright 1.52> monitors_eval_all.py --tool wpse|bulwark-sw|none
           [--case NAME ...] [--scenario NAME ...] [--release R ...]"""
import argparse, json, os, subprocess, sys, time

os.environ.setdefault('RT_PORT', '10400')
os.environ.setdefault('SHIM_PORT', '10401')
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import harness_ext
M = harness_ext.load()   # monitors_eval.py unchanged, plus the 'forged-profile' scenario branch (harness_ext.py)

K, R, PORT, BASE, UNSEEN, ENV = M.K, M.R, M.PORT, M.BASE, M.UNSEEN, M.ENV
assert PORT == 10400 or os.environ.get('RT_PORT'), PORT


class Containers:
    def __init__(self, *names): self.names = names
    def terminate(self):
        for n in self.names: subprocess.run(['docker', 'rm', '-f', n], capture_output=True)


def netns_client(image, cmd, env, mounts, app_port=5050, extra=()):
    """Client container in the network namespace of a socat container (localhost:8080 -> host Keycloak); the app's port
    is published on 127.0.0.1:PORT. Only containers named msc-mon-* are created or removed."""
    NET, APP = f'msc-mon-net-{PORT}', f'msc-mon-app-{PORT}'
    Containers(APP, NET).terminate()
    subprocess.run(['docker', 'run', '-d', '--name', NET, '-p', f'127.0.0.1:{PORT}:{app_port}', '--entrypoint', 'sh', 'alpine/socat', '-c',
                    'socat TCP-LISTEN:8080,fork,reuseaddr,bind=127.0.0.1 TCP:host.docker.internal:8080 & wait'], check=True, capture_output=True)
    a = ['docker', 'run', '-d', '--name', APP, '--network', 'container:' + NET]
    for k, v in env.items(): a += ['-e', f'{k}={v}']
    for m in mounts: a += ['-v', m]
    a += list(extra)
    subprocess.run(a + ['-w', '/app', image] + cmd, check=True, capture_output=True)
    return Containers(APP, NET)


def port_copy(src, d, old, new):
    """Copy of one file of the Client with its own port (the app's redirect URI and listener name the port 5050, the
    lane's port is PORT); the file is bind-mounted over the original, nothing else of the Client changes."""
    txt = open(src).read(); assert txt.count(old) >= 1, (src, old)
    p = os.path.join(d, os.path.basename(src)); open(p, 'w').write(txt.replace(old, new)); return p


def roadiz(rel, d):
    src = os.path.join(UNSEEN, 'clients', 'roadiz', rel, 'index.php')
    p = port_copy(src, d, 'localhost:5050', f'localhost:{PORT}')
    return netns_client('php:8.3-cli', ['php', '-S', f'0.0.0.0:{PORT}', 'index.php'],
                        {'ISSUER': R.ISSUER, 'CLIENT_ID': 'msc-unseen-roadiz', 'CLIENT_SECRET': ENV['RP_CLIENT_SECRET']},
                        [os.path.join(UNSEEN, 'clients', 'roadiz', rel) + ':/app', p + ':/app/index.php:ro'], app_port=PORT)


def feathers(rel, d):
    src = os.path.join(UNSEEN, 'clients', 'feathers', rel, 'app.js')
    p = port_copy(src, d, '5050', str(PORT))
    return netns_client('node:24-bookworm', ['node', 'app.js'],
                        {'CLIENT_ID': 'msc-unseen-feathers', 'CLIENT_SECRET': ENV['RP_CLIENT_SECRET'], 'JWT_SECRET': os.urandom(16).hex()},
                        [os.path.join(UNSEEN, 'clients', 'feathers', rel) + ':/app', p + ':/app/app.js:ro'], app_port=PORT)


def authlib_cache(rel, d):
    venv = {'1.6.10': '.venv-authlib-1610', '1.6.11': '.venv-authlib-1611'}[rel]
    env = dict(os.environ, OIDC_DISCOVERY=R.DISCOVERY, CLIENT_ID='msc-unseen-authlib-cache', CLIENT_SECRET=ENV['RP_CLIENT_SECRET'],
               REDIRECT_URI=BASE + '/cb', DB=os.path.join(d, 'users.db'), NO_PROXY='', no_proxy='')
    return subprocess.Popen([os.path.join(R.ROOT, venv, 'bin', 'python'), '-m', 'uvicorn', 'authlib_starlette_client:app', '--host', '127.0.0.1', '--port', str(PORT)],
                            cwd=os.path.join(R.ROOT, 'clients'), env=env, stdout=open(os.path.join(d, 'client.out'), 'w'), stderr=subprocess.STDOUT)


NEW = dict(
    **{'authlib-cache': dict(releases=['1.6.10', '1.6.11'], cid='msc-unseen-authlib-cache', redirect=BASE + '/cb', login=BASE + '/login',
                             cb='/cb', final=None, start=authlib_cache, scenarios=['conforming', 'login-csrf']),
       'roadiz': dict(releases=['2.7.17', '2.7.18'], cid='msc-unseen-roadiz', redirect=BASE + '/callback', login=BASE + '/login',
                      cb='/callback', final=None, start=roadiz, scenarios=['conforming', 'code-injected']),
       'feathers': dict(releases=['5.0.41', '5.0.42'], cid='msc-unseen-feathers', redirect=BASE + '/oauth/keycloak/callback',
                        login=BASE + '/oauth/keycloak', cb='/oauth/keycloak/callback', final=BASE + '/done', start=feathers,
                        scenarios=['conforming', 'forged-profile'])})
M.CASES.update(NEW)


if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('--tool', required=True, choices=['wpse', 'bulwark-sw', 'none'])
    ap.add_argument('--case', nargs='*'); ap.add_argument('--scenario', nargs='*'); ap.add_argument('--release', nargs='*')
    A = ap.parse_args(); os.makedirs(os.path.join(M.SCRATCH, 'work'), exist_ok=True)
    for name in (A.case or list(NEW)):
        c = M.CASES[name]; M.ensure_redirect(c['cid'], c['redirect'])
        for rel in (A.release or c['releases']):
            for sc in (A.scenario or c['scenarios']):
                r = M.one(A.tool, name, rel, sc)
                print(json.dumps({k: r.get(k) for k in ('run', 'final_url', 'final_page', 'idp_code_to_token', 'tool_blocking_lines', 'callback_reached_client')}), flush=True)
