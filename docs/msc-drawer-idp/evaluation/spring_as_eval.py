"""IdP-side CVE of Spring Authorization Server (PREDICTIONS-IDP.md, I10), with servers/spring-as (the default Spring
Boot 3.5.16 authorization server, no custom beans: one registered client, form login with a test user) built under
.deps/spring-as/<release> on the affected and the fixed release:
- I10 CVE-2026-41008 (1.5.7 / 1.5.8): authorization request with an invalid request_uri and an unregistered
  redirect_uri, anonymous browser -> I1 (the AS redirects the error to the attacker's redirect_uri).
  Fix (commit 381b1493b1, "Polish redirect flows"): the converter ignores redirect_uri when request_uri is present and
  the provider no longer redirects an invalid_request error on request_uri.
Conforming scenario: a logged-in code-flow login of the registered client.
On 1.5.8 the rejected request ends in sendError(400); Boot's default chain secures the /error dispatch, so the
browser sees a redirect to /login (server.log: "Authentication failed ... OAuth 2.0 Parameter: request_uri").
PAR is not advertised in the metadata of the default configuration; the request_uri branch of the authorization
endpoint is reached anyway (it is in OAuth2AuthorizationCodeRequestAuthenticationProvider), so nothing was enabled.
Build: for v in 1.5.7 1.5.8: copy servers/spring-as to .deps/spring-as/$v and run
  `JAVA_HOME=<JDK 17> mvn -q package -DskipTests -Dspring-authorization-server.version=$v` there.
Usage: MSC_DEV=1 JAR=<v3 jar> UA_PORT=8103 CLIENT_PORT=8104 python3 evaluation/spring_as_eval.py [--smoke]"""
import os, re, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import idp_runner as R
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')); import msc_test_env as T   # MSC_TEST_PASSWORD, MSC_TEST_SECRET

PORT = 5140; AS = f'localhost:{PORT}'; BASE = f'http://{AS}'
CLIENT = 'localhost:5141'; REDIRECT = f'http://{CLIENT}/cb'; EVIL = 'http://evil.example/cb'
USER, PASSWORD = 'tester', T.password()
JAVA17 = subprocess.run(['/usr/libexec/java_home', '-v', '17'], capture_output=True, text=True).stdout.strip()
CASES = {
    'spring-as-41008': {'releases': ['1.5.7', '1.5.8'], 'requirement': 'I1', 'client': 'msc-idp-client',
                        'attack': {'response_type': 'code', 'request_uri': 'urn:ietf:params:oauth:request_uri:msc-invalid',
                                   'redirect_uri': EVIL}},
}


def start(rel):
    def f(d):
        R.kill_port(PORT)
        env = dict(os.environ, PORT=str(PORT), ISSUER=BASE, REDIRECT_URIS=REDIRECT, USER_PASSWORD=PASSWORD,
                   JAVA_HOME=JAVA17)
        return subprocess.Popen([os.path.join(JAVA17, 'bin', 'java'), '-jar', 'target/spring-as-0.jar'],
                                cwd=os.path.join(R.ROOT, '.deps', 'spring-as', rel), env=env,
                                stdout=open(os.path.join(d, 'server.log'), 'w'), stderr=subprocess.STDOUT)
    return f


def login(b):
    """Form login of the test user (Spring Security default login page, with its CSRF token)."""
    page = b.get(BASE + '/login', timeout=30).text
    csrf = re.search(r'name="_csrf"[^>]*value="([^"]+)"', page).group(1)
    r = b.post(BASE + '/login', data={'username': USER, 'password': PASSWORD, '_csrf': csrf}, allow_redirects=False, timeout=30)
    if 'error' in (r.headers.get('Location') or ''): raise RuntimeError('login failed')


def scenario(case, sc):
    c = CASES[case]
    def f():
        b = R.browser(); b._own = {AS}
        if sc == 'conforming':
            login(b)
            q = {'response_type': 'code', 'client_id': c['client'], 'redirect_uri': REDIRECT, 'state': 's-conf',
                 'scope': 'openid profile'}
        else:                                           # as in the advisory: no login needed
            q = dict(c['attack'], client_id=c['client'], state='s-att')
        hops = R.follow(b, BASE + '/oauth2/authorize?' + R.urllib.parse.urlencode(q), {CLIENT, 'evil.example'})
        last = hops[0]                                  # the decision of the authorization endpoint
        loc = last[2] or ''
        target = loc.split('?')[0].split('#')[0].split(';')[0]
        summ = f'{last[0]}' + (f' -> {target}' if loc else '') + (' with code' if 'code=' in loc else '') + (' with error' if 'error=' in loc else '')
        if len(hops) > 1: summ += f' (then {hops[-1][0]} at {hops[-1][1].split(";")[0]})'
        return {'hops': hops, 'summary': summ}
    return f


if __name__ == '__main__':
    todo = [a for a in sys.argv[1:] if not a.startswith('--')] or list(CASES)
    reps = 1 if '--smoke' in sys.argv else R.REPS
    for case in todo:
        c = CASES[case]; names = []
        for rel in c['releases']:
            for sc in ('conforming', 'attack'):
                for k in range(1, reps + 1):
                    R.run(f'{case}-{rel}-{sc}-{k}', R.logger_config(case, AS, {'/oauth2/authorize': ['GET', 'POST'], '/oauth2/token': ['POST'], '/login': ['GET', 'POST']},
                          CLIENT, {'/cb': ['GET']}, [{'label': 'AuthRequest', 'generic': 'Request', 'path': '/oauth2/authorize'}]),
                          start(rel), BASE + '/.well-known/openid-configuration', scenario(case, sc), names)
        regs = {'C1': [REDIRECT], 'I1': [REDIRECT], 'I4': ['openid', 'profile']}
        m = R.model(case, 'reference-oidc-idp-authz.json', regs)
        R.summarize(case, c['releases'], ['conforming', 'attack'], m, c['requirement'], 'attack', names)
