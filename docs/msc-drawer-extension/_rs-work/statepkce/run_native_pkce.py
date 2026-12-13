"""GHSA-f263-c949-w85g / CVE-2020-7692, google-oauth-client: the authorization code flow of a native (public) Client
does not send PKCE before 1.31.0. One run per call. Starts the MSC Logger (listeners 11250 User-Agent and
11251 Client), the native Client (java/NativeApp.java built against google-oauth-client <lib>, loopback 11254), the
browser steps against the case's own Keycloak (11253, realm msc-rs-statepkce, client native-app), and checks the
capture with models/native-extended.json (the shipped extended model with the redirect URI and the issuer of this
deployment; PKCE requirements: C32, C14, C33).

Usage: run_native_pkce.py <lib 1.30.6|1.31.0> <conform|attack> <n>      (environment: STATEPKCE_SCRATCH)
conform: the victim's own login; the callback goes to the victim's native Client, which redeems the code with its verifier.
attack : the victim starts the same flow; the callback is delivered to a malicious loopback listener (the attacker's
         native app on the same device, RFC 7636 Section 1), which redeems the code without a code_verifier."""
import html, os, re, subprocess, sys, time, urllib.parse, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__))
S = os.environ['STATEPKCE_SCRATCH']  # scratch directory (jar copy, release binaries, Java deps); not in the repository
JAR = os.path.join(S, 'jar', 'msc-logger-2.jar')
MODEL = os.path.join('..', '..', 'models', 'native-extended.json')
JAVA = os.path.join(subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
P_UA, P_BACK, P_KC, P_NAT = 11250, 11251, 11253, 11254
REALM = '/realms/msc-rs-statepkce'
OIDC = REALM + '/protocol/openid-connect'
lib, scen, n = sys.argv[1], sys.argv[2], sys.argv[3]
secfile = os.path.join(S, 'secrets.env')
SEC = dict(l.strip().split('=', 1) for l in open(secfile) if '=' in l)
RUN = os.path.join(HERE, 'runs', f'native-{lib}-{scen}-{n}')
os.makedirs(RUN, exist_ok=True)
LOG = open(os.path.join(RUN, 'driver.log'), 'w')
CP = os.pathsep.join([os.path.join(S, 'java', f'build-{lib}'), os.path.join(S, 'java', f'deps-{lib}', '*')])
KCH = f'localhost:{P_KC}'


def config():
    return {'protocol': 'OIDC', 'sessionId': f'native-{lib}-{scen}-{n}', 'webapp': '', 'eventLog': 'events.jsonl',
            'keepAnomalous': True, 'defaultSource': 'User-Agent',
            'listeners': {str(P_UA): 'User-Agent', str(P_BACK): 'Client'},
            'endpoints': [
                {'actor': 'AS', 'host': KCH, 'path': OIDC + '/auth', 'methods': ['GET']},
                {'actor': 'AS', 'host': KCH, 'path': REALM + '/login-actions/authenticate', 'methods': ['POST']},
                {'actor': 'AS', 'host': KCH, 'path': OIDC + '/token', 'methods': ['POST']},
                {'actor': 'Client', 'host': f'localhost:{P_NAT}', 'path': '/cb', 'methods': ['GET']}],
            'labels': [
                {'label': 'AuthRequest', 'generic': 'Request', 'path': OIDC + '/auth', 'mandatoryParams': ['response_type', 'client_id', 'redirect_uri']},
                {'label': 'AuthResponse', 'generic': 'Response', 'path': REALM + '/login-actions/authenticate', 'requiredParams': ['code']},
                {'label': 'TokenRequest', 'generic': 'Request', 'path': OIDC + '/token', 'mandatoryParams': ['grant_type', 'code']},
                {'label': 'TokenResponse', 'generic': 'Response', 'path': OIDC + '/token', 'mandatoryParams': ['access_token']},
                {'label': 'Callback', 'generic': 'Request', 'path': '/cb', 'mandatoryParams': ['code']}],
            'metadata': ['response_type', 'client_id', 'redirect_uri', 'scope', 'state', 'nonce', 'code', 'iss', 'session_state',
                         'code_challenge', 'code_challenge_method', 'code_verifier', 'grant_type', 'access_token', 'id_token',
                         'token_type', 'expires_in', 'error', 'error_description', 'Authorization', 'Cache-Control', 'Pragma']}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Browser:
    def __init__(self):
        self.jar = {}
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({'http': f'http://127.0.0.1:{P_UA}'}), NoRedirect)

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
        # the driver logs paths and status codes only (no query: it holds the code)
        LOG.write(f'browser {code} {urllib.parse.urlparse(url).path}' + (' -> ' + urllib.parse.urlparse(headers["Location"]).path if headers.get('Location') else '') + '\n')
        return code, headers, text


def java(mode):
    return subprocess.Popen([JAVA, '-cp', CP, 'NativeApp', mode], cwd=RUN, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def read_until(p, prefix):
    while True:
        line = p.stdout.readline()
        if not line:
            raise SystemExit(f'native client ended before "{prefix}"')
        if line.startswith(prefix):
            return line.strip()
        LOG.write('native: ' + line.strip().split(' ')[0] + ' ...\n')  # status lines are written after this (below)


json_cfg = config()
import json
json.dump(json_cfg, open(os.path.join(RUN, 'config.json'), 'w'), indent=1)
logger = subprocess.Popen([JAVA, '-cp', JAR, 'eu.fbk.msclogger.StandaloneProxy', 'config.json'], cwd=RUN,
                          stdout=open(os.path.join(RUN, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)
for _ in range(120):
    if all(subprocess.run(['lsof', '-ti', f'tcp:{p}', '-sTCP:LISTEN'], capture_output=True).stdout.strip() for p in (P_UA, P_BACK)):
        break
    time.sleep(0.25)
procs = []
try:
    if scen == 'conform':
        victim = java('victim'); procs.append(victim)
        url = read_until(victim, 'URL ')[4:]
        LOG.write(f'native client started (victim), pkce {read_until(victim, "PKCE ")[5:]}\n')
    else:
        attacker = java('attacker'); procs.append(attacker)
        LOG.write('malicious loopback listener: ' + read_until(attacker, 'listening')[:9] + '\n')
        start = java('url'); procs.append(start)
        url = read_until(start, 'URL ')[4:]
        LOG.write(f'authorization URL issued to the victim, pkce {read_until(start, "PKCE ")[5:]}\n')
    b = Browser()
    code, h, text = b.req(url)
    m = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', text)
    assert m, 'no login form'
    code, h, _ = b.req(html.unescape(m.group(1)), {'username': SEC['VICTIM'], 'password': SEC['VICTIM_PASSWORD'], 'credentialId': ''})
    assert code == 302, f'login {code}'
    cb = h['Location']
    code, h, _ = b.req(cb)           # the callback reaches the native client (through the User-Agent listener)
    LOG.write(f'callback delivered, status {code}\n')
    for p in procs:
        try:
            out, _ = p.communicate(timeout=60)
        except subprocess.TimeoutExpired:
            p.kill(); out = '(timeout)'
        for line in (out or '').splitlines():
            if line.startswith(('victim', 'attacker', 'exception', 'callback', 'listening', 'URL', 'PKCE')) and 'URL' not in line:
                LOG.write('native: ' + line + '\n')
finally:
    time.sleep(1)
    for p in procs:
        if p.poll() is None:
            p.kill()
    logger.terminate(); logger.wait(timeout=20)
    LOG.close()
r = subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', MODEL, 'events.jsonl', '--json', 'checker-report.json'],
                   cwd=RUN, capture_output=True, text=True)
open(os.path.join(RUN, 'checker.txt'), 'w').write(r.stdout + r.stderr)
