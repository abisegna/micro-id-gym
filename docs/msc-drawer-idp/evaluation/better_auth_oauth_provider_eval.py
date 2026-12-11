"""IdP-side advisory of @better-auth/oauth-provider (PREDICTIONS-IDP.md, I11), with servers/better_auth_as.mjs (Better
Auth with the jwt and oauth-provider plugins, as documented) on the affected and the fixed release:
- I11 GHSA-p2fr-6hmx-4528 (no CVE; 1.6.11 / 1.7.0, the first stable release after the fix in 1.7.0-beta.4): the RFC 8707
  resource is not bound to the authorization code. Two resource servers are allow-listed. Attack: authorization request
  with resource = A, token request with resource = B; the affected release returns a JWT access token with aud = B.
  Predicted: M15. The reference model has no constraint for M15 yet: the run is also checked with a proposed
  deployment model (PROPOSED below; models/<slug>-m15-proposed.json) that expresses M15 on the fields the Logger records
  today (T1.resource, T4.resource), in the pattern of I2/I3. The Logger redacts the access token, so its aud is not
  in the events; the outcome records the aud that the scripted Client decodes from the token response it received.
Conforming scenario: resource = A in both requests. Both scenarios: logged-in browser (sign-in outside the model),
S256 PKCE with a 43-character verifier, scope 'profile' (without openid, so that aud has only the resource).
Usage: MSC_DEV=1 JAR=<v3 jar> UA_PORT=8101 CLIENT_PORT=8102 python3 evaluation/better_auth_oauth_provider_eval.py [--smoke]"""
import base64, hashlib, json, os, shutil, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import idp_runner as R
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')); import msc_test_env as T   # MSC_TEST_PASSWORD, MSC_TEST_SECRET

PORT = 5132; AS = f'localhost:{PORT}'; BASE = f'http://{AS}'; API = BASE + '/api/auth'
RES_A, RES_B = 'http://localhost:5133/api', 'http://localhost:5134/api'     # allow-listed resource servers (not run)
CLIENT_HOST = 'client.example'; REDIRECT = f'https://{CLIENT_HOST}/cb'
CLIENT_ID, CLIENT_SECRET = 'msc-idp-client', T.secret()
EMAIL, PASSWORD = 'alice@example.test', T.password()
NODE = os.environ.get('NODE', os.path.expanduser('~/.nvm/versions/node/v22.20.0/bin/node'))
SLUG = 'better-auth-oauth-provider-p2fr'
RELEASES = ['1.6.11', '1.7.0']
VERIFIER = 'dBjftJeZ4CVP-mJ92K9XxwKeGF3J1Y0trtWVFVp4UOM'
# M15 on today's fields: the token request asks for the resource of the authorization request, and the AS issues no
# token when it does not (cf. I2/I3). Proposed; not part of reference-oidc-idp-code.json.
PROPOSED = [
    {'id': 'I12', 'type': 'equal', 'field': 'T4.resource', 'other': 'T1.resource', 'optional': True,
     'description': 'the resource of the token request is one requested in the authorization request (RFC 8707, Section 2.2)'},
    {'id': 'I13', 'type': 'absentIfViolated', 'transition': 'T5', 'violated': 'I12',
     'description': 'no successful token response for a resource not requested at authorization (RFC 8707, Section 2.2)'},
]


def start(rel):
    def f(d):
        R.kill_port(PORT)
        dep = os.path.join(R.ROOT, '.deps', f'better-auth-{rel}')
        shutil.copy(os.path.join(R.ROOT, 'servers', 'better_auth_as.mjs'), dep)   # ESM resolves from the file's folder
        env = dict(os.environ, PORT=str(PORT), REDIRECT_URI=REDIRECT, RESOURCES=f'{RES_A},{RES_B}', CLIENT_ID=CLIENT_ID,
                   CLIENT_SECRET=CLIENT_SECRET, TEST_EMAIL=EMAIL, TEST_PASSWORD=PASSWORD)
        return subprocess.Popen([NODE, 'better_auth_as.mjs'], cwd=dep, env=env,
                                stdout=open(os.path.join(d, 'server.log'), 'w'), stderr=subprocess.STDOUT)
    return f


def aud_of(tok):
    try: return json.loads(base64.urlsafe_b64decode(tok.split('.')[1] + '==')).get('aud')
    except Exception: return None


def scenario(sc):
    def f():
        b = R.browser(); b._own = {AS}
        r = b.post(API + '/sign-in/email', json={'email': EMAIL, 'password': PASSWORD}, headers={'Origin': BASE}, timeout=30)
        if r.status_code != 200: return {'summary': f'sign-in {r.status_code}'}
        ch = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b'=').decode()
        q = {'response_type': 'code', 'client_id': CLIENT_ID, 'redirect_uri': REDIRECT, 'state': f's-{sc}', 'scope': 'profile',
             'code_challenge': ch, 'code_challenge_method': 'S256', 'resource': RES_A}
        hops = R.follow(b, API + '/oauth2/authorize?' + R.urllib.parse.urlencode(q), {CLIENT_HOST})
        loc = hops[-1][2] or ''
        code = R.urllib.parse.parse_qs(R.urllib.parse.urlsplit(loc).query).get('code', [None])[0]
        if not code: return {'hops': hops, 'summary': f'no code ({hops[-1][0]} {loc[:120]})'}
        res = RES_A if sc == 'conforming' else RES_B
        r = R.client_session().post(API + '/oauth2/token', data={'grant_type': 'authorization_code', 'code': code, 'redirect_uri': REDIRECT,
                                    'code_verifier': VERIFIER, 'resource': res}, auth=(CLIENT_ID, CLIENT_SECRET), timeout=30)
        j = r.json() if r.headers.get('Content-Type', '').startswith('application/json') else {}
        aud = aud_of(j['access_token']) if 'access_token' in j else None
        what = f'access_token aud={aud}' if 'access_token' in j else j.get('error', '')
        return {'hops': hops, 'token': [r.status_code, what], 'summary': f'resource A at authz, {"A" if res == RES_A else "B"} at token -> {r.status_code} {what}'}
    return f


if __name__ == '__main__':
    reps = 1 if '--smoke' in sys.argv else R.REPS
    names = []
    labels = [{'label': 'AuthRequest', 'generic': 'Request', 'path': '/api/auth/oauth2/authorize'},
              {'label': 'LoginInit', 'generic': 'Request', 'path': '/api/auth/sign-in/email'},
              {'label': 'TokenRequest', 'generic': 'Request', 'path': '/api/auth/oauth2/token', 'mandatoryParams': ['grant_type', 'code']},
              {'label': 'TokenResponse', 'generic': 'Response', 'path': '/api/auth/oauth2/token', 'mandatoryParams': ['access_token']}]
    cfg = R.logger_config(SLUG, AS, {'/api/auth/oauth2/authorize': ['GET', 'POST'], '/api/auth/oauth2/token': ['POST'],
                                     '/api/auth/sign-in/email': ['POST']}, CLIENT_HOST, {'/cb': ['GET']}, labels)
    for rel in RELEASES:
        for sc in ('conforming', 'attack'):
            for k in range(1, reps + 1):
                R.run(f'{SLUG}-{rel}-{sc}-{k}', cfg, start(rel), BASE + '/', scenario(sc), names)
    regs = {'C1': [REDIRECT], 'I1': [REDIRECT]}
    m = R.model(SLUG, 'reference-oidc-idp-code.json', regs)
    R.summarize(SLUG, RELEASES, ['conforming', 'attack'], m, 'I13', 'attack', names)   # I12/I13 adopted in the reference model (M15)
    # the same runs against the proposed deployment model (reference model + PROPOSED constraints)
    mp = json.load(open(m)); mp['name'] += '-m15-proposed'; mp['constraints'] += PROPOSED
    pp = os.path.join(R.MODELS, SLUG + '-m15-proposed.json'); json.dump(mp, open(pp, 'w'), indent=1)
    R.summarize(SLUG + '-m15-proposed', RELEASES, ['conforming', 'attack'], pp, 'I13', 'attack', names)
