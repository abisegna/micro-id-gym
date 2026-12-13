"""CVE-2017-1000069 (GHSA-rrm8-32g4-w8m3), oauth2_proxy: login CSRF, the callback is accepted although its state was
not issued to a sign-in of this browser. One run per call: starts the MSC Logger (User-Agent listener 11250, Client
back-channel listener 11251), drives one scenario against oauth2_proxy (container, port 11252) and the case's own
Keycloak (port 11253, realm msc-rs-statepkce), then checks the capture with models/op-nonce-appaccess.json (the
shipped reference-oidc-code-confidential-nonce-appaccess.json with the redirect URI of this deployment in C1).

Usage: run_op_csrf.py <release 2.1|2.2> <scenario conform|attack> <n>      (environment: STATEPKCE_SCRATCH)
conform: a login of the victim (alice) in her browser, through the Logger.
attack : the attacker (mallory) signs in at the IdP in his own browser, NOT through the Logger (the capture is the
         victim's browser, as in the W8 case), and stops before the callback; the victim's browser is then sent to
         the attacker's callback URL exactly as the IdP issued it (his code and the state the Client gave him).
The victim's browser behaves as a browser: it follows the redirections it receives and requests nothing else, so
the access to the application (GET /) is observed only if the Client redirects the browser to it.
Writes only tags/claims (events.jsonl) and the checker report under the run directory, never tokens or codes."""
import html, json, os, re, subprocess, sys, time, urllib.parse, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__))
S = os.environ['STATEPKCE_SCRATCH']   # scratch directory (jar, release binaries, secrets); not in the repository
JAR = os.path.join(S, 'jar', 'msc-logger-2.jar')
MODEL = os.path.join('..', '..', 'models', 'op-nonce-appaccess.json')
JAVA = os.path.join(subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
P_UA, P_BACK, P_OP, P_KC = 11250, 11251, 11252, 11253
REALM = '/realms/msc-rs-statepkce'
OIDC = REALM + '/protocol/openid-connect'
OP = f'http://localhost:{P_OP}'
rel, scen, n = sys.argv[1], sys.argv[2], sys.argv[3]
SEC = dict(l.strip().split('=', 1) for l in open(os.path.join(S, 'secrets.env')) if '=' in l)
RUN = os.path.join(HERE, 'runs', f'op-{rel}-{scen}-{n}')
os.makedirs(RUN, exist_ok=True)
LOG = open(os.path.join(RUN, 'driver.log'), 'w')


def config():
    ep = []
    for h in (f'localhost:{P_KC}', f'localhost.:{P_KC}'):
        ep += [{'actor': 'AS', 'host': h, 'path': OIDC + '/auth', 'methods': ['GET']},
               {'actor': 'AS', 'host': h, 'path': REALM + '/login-actions/authenticate', 'methods': ['POST']},
               {'actor': 'AS', 'host': h, 'path': OIDC + '/token', 'methods': ['POST']}]
    ep += [{'actor': 'Client', 'host': f'localhost:{P_OP}', 'path': '/oauth2/callback', 'methods': ['GET']},
           {'actor': 'Client', 'host': f'localhost:{P_OP}', 'path': '/oauth2/start', 'methods': ['GET']},
           {'actor': 'Client', 'host': f'localhost:{P_OP}', 'path': '/', 'methods': ['GET']}]
    return {'protocol': 'OIDC', 'sessionId': f'op-{rel}-{scen}-{n}', 'webapp': '', 'eventLog': 'events.jsonl', 'keepAnomalous': True,
            'defaultSource': 'User-Agent', 'listeners': {str(P_UA): 'User-Agent', str(P_BACK): 'Client'}, 'endpoints': ep,
            'labels': [
                {'label': 'AuthRequest', 'generic': 'Request', 'path': OIDC + '/auth', 'mandatoryParams': ['response_type', 'client_id', 'redirect_uri']},
                {'label': 'AuthResponse', 'generic': 'Response', 'path': REALM + '/login-actions/authenticate', 'requiredParams': ['code']},
                {'label': 'TokenRequest', 'generic': 'Request', 'path': OIDC + '/token', 'mandatoryParams': ['grant_type', 'code']},
                {'label': 'TokenResponse', 'generic': 'Response', 'path': OIDC + '/token', 'mandatoryParams': ['access_token']},
                {'label': 'Callback', 'generic': 'Request', 'path': '/oauth2/callback', 'mandatoryParams': ['code']},
                {'label': 'LoginInit', 'generic': 'Request', 'path': '/oauth2/start'},
                {'label': 'AppAccess', 'generic': 'Request', 'path': '/'}],
            'metadata': ['response_type', 'client_id', 'redirect_uri', 'scope', 'state', 'nonce', 'code', 'iss', 'session_state',
                         'grant_type', 'access_token', 'id_token', 'token_type', 'expires_in', 'error', 'error_description',
                         'Authorization', 'Cache-Control', 'Pragma', 'WWW-Authenticate']}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Browser:
    def __init__(self, name, through_logger):
        self.name, self.jar = name, {}
        proxy = {'http': f'http://127.0.0.1:{P_UA}'} if through_logger else {}
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler(proxy), NoRedirect)

    def req(self, url, data=None):
        h = {}
        ck = self.jar.get(urllib.parse.urlparse(url).netloc, {})
        if ck:
            h['Cookie'] = '; '.join(f'{k}={v}' for k, v in ck.items())
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        try:
            resp = self.opener.open(urllib.request.Request(url, data=body, headers=h), timeout=30)
            code, headers, text = resp.status, resp.headers, resp.read().decode('utf-8', 'replace')
        except urllib.error.HTTPError as e:
            code, headers, text = e.code, e.headers, e.read().decode('utf-8', 'replace')
        for sc in headers.get_all('Set-Cookie') or []:
            k, _, v = sc.split(';', 1)[0].partition('=')
            self.jar.setdefault(urllib.parse.urlparse(url).netloc, {})[k.strip()] = v.strip()
        # paths and status codes only (the query holds the code)
        LOG.write(f'{self.name} {code} {urllib.parse.urlparse(url).path}' + (' -> ' + urllib.parse.urlparse(headers["Location"]).path if headers.get('Location') else '') + '\n')
        return code, headers, text

    def login(self, user, pw):
        """Sign-in up to the redirection of the IdP to the callback; returns the callback URL."""
        code, h, _ = self.req(OP + '/oauth2/start')
        code, h, text = self.req(h['Location'])
        m = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', text)
        assert m, 'no login form'
        code, h, _ = self.req(html.unescape(m.group(1)), {'username': user, 'password': pw, 'credentialId': ''})
        assert code == 302, f'login {code}'
        return h['Location']

    def follow(self, url):
        """Requests the URL and follows the redirections it receives, as a browser does; returns the last status and body."""
        for _ in range(6):
            code, h, text = self.req(url)
            if code not in (301, 302, 303, 307) or not h.get('Location'):
                return code, text
            url = urllib.parse.urljoin(url, h['Location'])
        return code, text


json.dump(config(), open(os.path.join(RUN, 'config.json'), 'w'), indent=1)
proc = subprocess.Popen([JAVA, '-cp', JAR, 'eu.fbk.msclogger.StandaloneProxy', 'config.json'], cwd=RUN,
                        stdout=open(os.path.join(RUN, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)
try:
    for _ in range(120):
        if all(subprocess.run(['lsof', '-ti', f'tcp:{p}', '-sTCP:LISTEN'], capture_output=True).stdout.strip() for p in (P_UA, P_BACK)):
            break
        time.sleep(0.25)
    else:
        raise SystemExit('logger did not listen')
    victim = Browser('victim', True)
    if scen == 'conform':
        cb = victim.login(SEC['VICTIM'], SEC['VICTIM_PASSWORD'])
    else:
        cb = Browser('attacker', False).login(SEC['ATTACKER'], SEC['ATTACKER_PASSWORD'])
        assert urllib.parse.urlparse(cb).path == '/oauth2/callback'
    code, text = victim.follow(cb)
    LOG.write(f'outcome: last status {code}, application served: {"upstream-ok" in text}\n')
finally:
    time.sleep(1)
    proc.terminate(); proc.wait(timeout=20)
    LOG.close()
r = subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', MODEL, 'events.jsonl', '--json', 'checker-report.json'],
                   cwd=RUN, capture_output=True, text=True)
open(os.path.join(RUN, 'checker.txt'), 'w').write(r.stdout + r.stderr)
