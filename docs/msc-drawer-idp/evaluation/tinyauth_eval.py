"""I4 Tinyauth CVE-2026-32245 (GHSA-xg2q-62g2-cvcm, PREDICTIONS-IDP.md): the OIDC token endpoint never compares the
ClientID stored with the code with the authenticating client. Fix b2a1bfb ("validate client id on oidc token
endpoint", 2026-03-11), first released in v5.0.3; affected release v5.0.2 (the tag before). Images
ghcr.io/steveiliop56/tinyauth:v5.0.2 / :v5.0.3, run unchanged, one container per run.

Deployment: one local user, two OIDC clients A and B with different registered redirect URIs (A: localhost:5111/cb,
B: localhost:5112/cb). The browser (UA proxy) logs in (POST /api/user/login, outside the model), opens the
authorization page GET /authorize?... of client A (T1; Tinyauth's SPA then POSTs the same parameters as JSON to
/api/oidc/authorize and receives the code in a JSON body, then navigates to the callback by JavaScript: there is no
HTTP redirect, so T2 is absent and the code is read from the JSON body). The Client (CLIENT_PORT proxy) redeems the
code at /api/oidc/token with client_secret_post (T4):
- conforming: client A with its own credentials;
- attack: client B with its own credentials and A's code and redirect_uri (the advisory's scenario).
Predicted requirement I3 (model reference-oidc-idp-code.json).

Adaptations (same on both releases): Tinyauth requires an https issuer and an app URL with at least three labels,
so APPURL=https://auth.msc.localhost while the test talks plain HTTP to localhost:5110; the session cookie is set for
Domain=msc.localhost, so the scripted browser copies it into a Cookie header (cookie_hook) instead of relying on the
cookie jar. Test values only.
Usage: MSC_DEV=1 JAR=<v3 jar> UA_PORT=8095 CLIENT_PORT=8096 python3 evaluation/tinyauth_eval.py [--smoke]"""
import os, re, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import idp_runner as R
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')); import msc_test_env as T   # MSC_TEST_PASSWORD, MSC_TEST_SECRET

SLUG = 'tinyauth-32245'
PORT = 5110; AS = f'localhost:{PORT}'; BASE = f'http://{AS}'
RELEASES = ['v5.0.2', 'v5.0.3']
IMAGE = 'ghcr.io/steveiliop56/tinyauth:'
USER, PASSWORD = 'msctest', T.password()
A = {'id': 'msc-client-a', 'secret': T.secret() + '-a', 'redirect': 'http://localhost:5111/cb'}
B = {'id': 'msc-client-b', 'secret': T.secret() + '-b', 'redirect': 'http://localhost:5112/cb'}


def bcrypt_hash(pw):
    return subprocess.run(['htpasswd', '-nbB', 'x', pw], capture_output=True, text=True, check=True).stdout.strip().split(':', 1)[1]


HASH = bcrypt_hash(PASSWORD)


class Container:
    def __init__(self, name, d):
        self.name, self.d = name, d

    def terminate(self):
        log = subprocess.run(['docker', 'logs', self.name], capture_output=True, text=True)
        open(os.path.join(self.d, 'server.log'), 'w').write(log.stdout + log.stderr)
        subprocess.run(['docker', 'rm', '-f', self.name], capture_output=True)


def start(rel):
    def f(d):
        name = 'msc-idp-i4-tinyauth'
        subprocess.run(['docker', 'rm', '-f', name], capture_output=True)
        args = ['--appurl=https://auth.msc.localhost', '--analytics.enabled=false', '--resources.enabled=false',
                f'--auth.users={USER}:{HASH}']
        for k, c in (('a', A), ('b', B)):
            args += [f'--oidc.clients.{k}.clientid={c["id"]}', f'--oidc.clients.{k}.clientsecret={c["secret"]}',
                     f'--oidc.clients.{k}.trustedredirecturis={c["redirect"]}', f'--oidc.clients.{k}.name=Client {k.upper()}']
        subprocess.run(['docker', 'run', '-d', '--name', name, '-p', f'127.0.0.1:{PORT}:3000', IMAGE + rel] + args,
                       capture_output=True, check=True)
        return Container(name, d)
    return f


def cookie_hook(s):
    jar = {}
    def hook(r, *a, **kw):
        for h in r.raw.headers.getlist('Set-Cookie') if hasattr(r.raw.headers, 'getlist') else []:
            k, v = h.split(';', 1)[0].split('=', 1)
            jar[k.strip()] = v
        if jar: s.headers['Cookie'] = '; '.join(f'{k}={v}' for k, v in jar.items())
    s.hooks['response'].append(hook)


def scenario(sc):
    def f():
        b = R.browser(); b._own = {AS}; cookie_hook(b)
        r = b.post(BASE + '/api/user/login', json={'username': USER, 'password': PASSWORD}, timeout=30)   # outside the model
        if r.status_code != 200: return {'summary': f'login failed {r.status_code}'}
        q = {'response_type': 'code', 'client_id': A['id'], 'redirect_uri': A['redirect'], 'scope': 'openid profile', 'state': 's-' + sc}
        b.get(BASE + '/authorize?' + R.urllib.parse.urlencode(q), timeout=30)                              # T1 (SPA page)
        r = b.post(BASE + '/api/oidc/authorize', json=q, timeout=30)                                          # the SPA's call
        m = re.search(r'[?&]code=([^&]+)', r.json().get('redirect_uri', ''))
        if not m: return {'summary': f'no code: {r.status_code} {r.text[:120]}'}
        code = m.group(1)
        who = A if sc == 'conforming' else B
        c = R.client_session()
        t = c.post(BASE + '/api/oidc/token', data={'grant_type': 'authorization_code', 'code': code, 'redirect_uri': A['redirect'],
                                                   'client_id': who['id'], 'client_secret': who['secret']}, timeout=30)
        body = t.json() if t.headers.get('content-type', '').startswith('application/json') else {}
        summ = f'token request by {who["id"]}: {t.status_code}' + (' with access_token' if 'access_token' in body else '') + \
               (f' error={body["error"]}' if 'error' in body else '')
        return {'token_status': t.status_code, 'token_body_keys': sorted(body), 'summary': summ}
    return f


if __name__ == '__main__':
    reps = 1 if '--smoke' in sys.argv else R.REPS
    names = []
    cfg = R.logger_config(SLUG, AS, {'/authorize': ['GET'], '/api/oidc/authorize': ['POST'], '/api/oidc/token': ['POST'],
                                     '/api/user/login': ['POST']},
                          'localhost:5111', {'/cb': ['GET']},
                          [{'label': 'AuthRequest', 'generic': 'Request', 'path': '/authorize', 'mandatoryParams': ['response_type', 'client_id', 'redirect_uri']},
                           {'label': 'TokenRequest', 'generic': 'Request', 'path': '/api/oidc/token', 'mandatoryParams': ['grant_type', 'code']},
                           {'label': 'TokenResponse', 'generic': 'Response', 'path': '/api/oidc/token', 'mandatoryParams': ['access_token']}])
    # the SPA redirects the browser with the URL returned in the JSON field redirect_uri of /api/oidc/authorize (Logger v3)
    cfg['redirectFields'] = ['redirect_uri']
    for rel in RELEASES:
        for sc in ('conforming', 'attack'):
            for k in range(1, reps + 1):
                R.run(f'{SLUG}-{rel}-{sc}-{k}', cfg, start(rel), BASE + '/api/healthz', scenario(sc), names)
    m = R.model(SLUG, 'reference-oidc-idp-code.json', {'C1': [A['redirect']], 'I1': [A['redirect']]})
    R.summarize(SLUG, RELEASES, ['conforming', 'attack'], m, 'I3', 'attack', names)
