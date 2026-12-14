"""Measured runs for node-saml / passport-saml CVE-2025-54369 & CVE-2025-54419 through the shipped MSC Logger.
5 conforming + 5 attack per release, consecutive, no retry, no overwrite. Local reconstructed SAML IdP (throwaway
signer) on 13901; SP (the release under test) on 13900; MSC Logger browser listener on 13910. The shipped jar and
the shipped reference-saml-sso.json are used unchanged (only S1 / S20.map / trustedSigners are deployment-fitted).
Usage: eval.py <pkg: node-saml|passport-saml> <scratch> <release-tag> [<release-tag> ...]
  env: SUBJECT (default fakeadmin). node_modules expected at <scratch>/nm/<rel>/node_modules (node-saml) or
       <scratch>/nm/ps-<rel>/node_modules (passport-saml); IdP signer node_modules at <scratch>/nm/5.1.0.
"""
import base64, hashlib, json, os, subprocess, sys, time, urllib.request, urllib.error

PKG, SCRATCH = sys.argv[1], sys.argv[2]
RELEASES = sys.argv[3:]
HERE = os.path.dirname(os.path.abspath(__file__))
EXT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))            # docs/msc-drawer-extension
ROOT = os.path.dirname(os.path.dirname(EXT))                            # micro-id-gym
JAR = os.path.join(ROOT, 'frontend', 'msc-logger-2', 'msc-logger-2.jar')
MODEL_SRC = os.path.join(ROOT, 'frontend', 'msc-logger-2', 'config', 'reference-saml-sso.json')
JAVA = os.path.join(subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
VENV = os.path.join(EXT, '..', 'msc-drawer-conformance-clients', '.venv', 'bin', 'python')
VENV = os.path.abspath(VENV)

P_BROWSER, P_SP, P_IDP = 13910, 13900, 13901
CID = 'rs-saml-local-sp'                       # SP issuer / audience
IDP_ISSUER = 'http://localhost:%d/sso' % P_IDP  # IdP entityID (Response Issuer)
IDP_SSO = 'http://localhost:%d/sso' % P_IDP
ACS = 'http://localhost:%d/acs' % P_SP
SUBJECT = os.environ.get('SUBJECT', 'fakeadmin')
KEY = os.path.join(SCRATCH, 'oracle', 'idp.key')
CRT = os.path.join(SCRATCH, 'oracle', 'idp.crt')
IDP_NM = os.path.join(SCRATCH, 'nm', '5.1.0', 'node_modules')   # xml-crypto for the IdP signer
RUNS = os.path.join(HERE, 'runs'); os.makedirs(RUNS, exist_ok=True)
MODEL = os.path.join(HERE, 'models', '%s-sso.json' % PKG)
C_SP, C_IDP = 'nr7-%s-sp' % PKG, 'nr7-%s-idp' % PKG


def sha(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest()


def cert_fp():
    pem = open(CRT).read()
    der = base64.b64decode(''.join(l for l in pem.splitlines() if 'CERTIFICATE' not in l))
    return hashlib.sha256(der).hexdigest()


def build_model():
    m = json.load(open(MODEL_SRC))
    for c in m['constraints']:
        if c['id'] == 'S1': c['values'] = [ACS]
        if c['id'] == 'S20': c['map'] = {IDP_SSO: IDP_ISSUER}
    m['trustedSigners'] = {IDP_ISSUER: [cert_fp()]}
    json.dump(m, open(MODEL, 'w'), indent=1)
    return cert_fp()


def logger_config(name, events):
    cfg = json.load(open(os.path.join(EXT, '..', 'msc-drawer-conformance-saml', 'config', 'saml-keycloak.json')))
    cfg['sessionId'] = 'nr7-' + name
    cfg['eventLog'] = events
    cfg['webapp'] = ''
    cfg['listeners'] = {str(P_BROWSER): 'User-Agent'}
    cfg['endpoints'] = [
        {'actor': 'IdP', 'host': 'localhost:%d' % P_IDP, 'path': '/sso', 'methods': ['GET', 'POST']},
        {'actor': 'SP', 'host': 'localhost:%d' % P_SP, 'path': '/login', 'methods': ['GET']},
        {'actor': 'SP', 'host': 'localhost:%d' % P_SP, 'path': '/acs', 'methods': ['POST'], 'contentTypes': ['application/x-www-form-urlencoded']},
        {'actor': 'SP', 'host': 'localhost:%d' % P_SP, 'path': '/app', 'methods': ['GET']},
    ]
    cfg['labels'] = [
        {'label': 'LoginInit', 'generic': 'Request', 'path': '/login'},
        {'label': 'AuthnRequest', 'generic': 'Request', 'path': '/sso', 'requiredParams': ['SAMLRequest']},
        {'label': 'SAMLResponse', 'generic': 'Response', 'path': '/sso', 'requiredParams': ['SAMLResponse']},
        {'label': 'ACS', 'generic': 'Request', 'path': '/acs', 'mandatoryParams': ['SAMLResponse']},
        {'label': 'AppAccess', 'generic': 'Request', 'path': '/app'},
    ]
    cfg['metadata'] = cfg.get('metadata', []) + ['SignedSubjectNameID', 'username']
    return cfg


def wait(port, path, tries=120):
    for _ in range(tries):
        try:
            urllib.request.urlopen('http://127.0.0.1:%d%s' % (port, path), timeout=2); return True
        except urllib.error.HTTPError:
            return True
        except Exception:
            time.sleep(0.5)
    return False


def nm_dir(rel):
    sub = ('ps-' + rel) if PKG == 'passport-saml' else rel
    return os.path.join(SCRATCH, 'nm', sub, 'node_modules')


def start_idp():
    subprocess.run(['docker', 'rm', '-f', C_IDP], capture_output=True)
    env = {'IDP_PORT': str(P_IDP), 'IDP_KEY': '/k/idp.key', 'IDP_CERT': '/k/idp.crt',
           'ACS': ACS, 'AUD': CID, 'IDP_ISSUER': IDP_ISSUER, 'SUBJECT': SUBJECT}
    a = ['docker', 'run', '-d', '--name', C_IDP, '-p', '127.0.0.1:%d:%d' % (P_IDP, P_IDP),
         '-v', os.path.join(HERE, 'idp.js') + ':/app/idp.js:ro',
         '-v', IDP_NM + ':/app/node_modules:ro',
         '-v', os.path.dirname(KEY) + ':/k:ro', '-w', '/app']
    for k, v in env.items(): a += ['-e', '%s=%s' % (k, v)]
    r = subprocess.run(a + ['node:24-bookworm', 'node', 'idp.js'], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def start_sp(rel):
    subprocess.run(['docker', 'rm', '-f', C_SP], capture_output=True)
    env = {'CID': CID, 'IDP_SSO': IDP_SSO, 'IDP_CERT': open(CRT).read(),
           'APP_SECRET': os.urandom(8).hex(), 'PORT': str(P_SP)}
    a = ['docker', 'run', '-d', '--name', C_SP, '-p', '127.0.0.1:%d:%d' % (P_SP, P_SP),
         '-v', os.path.join(HERE, 'sp', 'app.js') + ':/app/app.js:ro',
         '-v', nm_dir(rel) + ':/app/node_modules:ro', '-w', '/app']
    for k, v in env.items(): a += ['-e', '%s=%s' % (k, v)]
    r = subprocess.run(a + ['node:24-bookworm', 'node', 'app.js'], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def stop(c):
    subprocess.run(['docker', 'rm', '-f', c], capture_output=True)


def one(rel, scenario, n):
    name = '%s-%s-%s-%d' % (PKG, rel, scenario, n)
    d = os.path.join(RUNS, name)
    if os.path.exists(d):
        print('  skip existing', name); return
    os.makedirs(d)
    events = os.path.join(d, 'events.jsonl')
    cfgp = os.path.join(d, 'config.json'); json.dump(logger_config(name, events), open(cfgp, 'w'), indent=1)
    proxy = subprocess.Popen([JAVA, '-cp', JAR, 'eu.fbk.msclogger.StandaloneProxy', cfgp], cwd=d,
                             stdout=open(os.path.join(d, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)
    time.sleep(1.5)
    try:
        cmd = [VENV, os.path.join(HERE, 'driver.py'), '--proxy', 'http://127.0.0.1:%d' % P_BROWSER,
               '--sp', 'http://localhost:%d' % P_SP, '--login', '/login', '--acs', '/acs', '--app', '/app',
               '--transform', 'none' if scenario == 'conforming' else 'pi']
        o = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        open(os.path.join(d, 'browser.log'), 'w').write(o.stdout + o.stderr[-1500:])
    finally:
        proxy.terminate(); proxy.wait(timeout=20)
    time.sleep(0.8)
    out = os.path.join(d, 'checker-report.json')
    subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', MODEL, events, '--json', out],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    rep = json.load(open(out)); rep = rep[0] if isinstance(rep, list) else rep
    rep['run'] = name; json.dump(rep, open(out, 'w'), indent=1)
    fails = sorted({c['id'] for c in rep.get('constraints', []) if c.get('status') == 'fail'})
    oc = [l for l in o.stdout.splitlines() if l.startswith('outcome:')]
    print('  %-34s fails=%s | %s' % (name, fails, (oc[-1] if oc else '')[:80]), flush=True)
    return fails


if __name__ == '__main__':
    for p in (P_BROWSER, P_SP, P_IDP):
        busy = subprocess.run(['lsof', '-ti', 'tcp:%d' % p, '-sTCP:LISTEN'], capture_output=True, text=True).stdout.strip()
        assert not busy, 'port %d busy' % p
    print('jar sha256:', sha(JAR)[:16])
    print('trusted signer fp:', build_model())
    start_idp(); assert wait(P_IDP, '/sso?SAMLRequest=x'), 'IdP down'
    try:
        for rel in RELEASES:
            print('== %s release %s ==' % (PKG, rel), flush=True)
            start_sp(rel); assert wait(P_SP, '/app'), 'SP down'
            for sc in ('conforming', 'attack'):
                for n in range(1, 6):
                    one(rel, sc, n)
            stop(C_SP)
    finally:
        stop(C_SP); stop(C_IDP)
    print('done', flush=True)
