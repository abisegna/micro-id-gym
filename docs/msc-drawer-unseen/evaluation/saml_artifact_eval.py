"""Unseen CVEs 13 and 14: SAML HTTP-Artifact binding (SAML Bindings 3.6), SP that trusts two IdPs, A = Keycloak realm
msc-study (artifact binding), B = clients/saml-artifact-idp/attacker_idp.py, a federation IdP controlled by the
attacker, whose artifact resolution service runs over TLS.
  --case ssp  CVE 13, GHSA-6929-8p9f-26jx (simplesamlphp/saml2-legacy < 4.20.2): unchanged SimpleSAMLphp releases
              2.5.0 (saml2-legacy 4.20.1) and 2.5.2 (4.20.3, fixed) as SP. In the affected release a Response
              resolved over TLS from B is accepted as validated by the TLS validator even if it names A as Issuer.
  --case lib  CVE 14, GHSA-r7hw-jx6r-756g (simplesamlphp/saml2 6.2.2-6.2.3): an ACS built on the HTTP-Artifact binding
              of simplesamlphp/saml2 6.2.3 and 6.2.4 (fixed), in SimpleSAMLphp 2.5.2 (configure_sp.py): the affected
              binding returns an unsigned embedded Response without verifying it.
Scenarios: conforming (SP-initiated login at A, artifact resolved at A); idp-artifact: the browser opens B's
IdP-initiated URL; B's artifact is resolved at B, which answers with an unsigned Response naming A as Issuer and the
test user of A as NameID. Model: reference-saml-sso-artifact.json (profile v2), requirement C23.
v1 prediction (PREDICTIONS.md, items 13-14): not detected (the Logger did not decode the back channel).
Usage: MSC_PROFILE=v2 python3 evaluation/saml_artifact_eval.py --case ssp|lib [--smoke] [--reuse]"""
import json, os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import runner as R
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')); import msc_test_env as T   # MSC_TEST_SECRET
CASE = sys.argv[sys.argv.index('--case') + 1]
IDPDIR = os.path.join(R.ROOT, 'clients', 'saml-artifact-idp')
if CASE == 'ssp':
    SLUG, ENTITY, TREES = 'simplesamlphp-artifact', 'msc-unseen-ssp-art', {r: os.path.join('clients', 'simplesamlphp-artifact', r) for r in ('2.5.0', '2.5.2')}
    ACS_PATH = '/module.php/saml/sp/saml2-acs.php/default-sp'; KIND = 'ssp'
else:
    SLUG, ENTITY, TREES = 'saml2-artifact', 'urn:msc-unseen:saml2-art', {r: os.path.join('clients', 'saml2-artifact-sp', r) for r in ('6.2.3', '6.2.4')}
    ACS_PATH = '/artifact-acs.php'; KIND = 'lib'
PORT = 5080; ACS = f'http://localhost:{PORT}{ACS_PATH}'
A, B = 'http://localhost:8080/realms/msc-study', 'http://localhost:8703/idp-b'
SCENARIOS = ['conforming', 'idp-artifact']
SP = ['--sp', f'http://localhost:{PORT}', '--login', '/login.php', '--acs', ACS_PATH, '--app', '/app.php']

def keycloak_client():
    tok = R.setup_realm.admin()
    c = {'clientId': ENTITY, 'protocol': 'saml', 'enabled': True, 'redirectUris': [ACS], 'frontchannelLogout': False,
         'attributes': {'saml.client.signature': 'false', 'saml.server.signature': 'true', 'saml.assertion.signature': 'true',
                        'saml.force.post.binding': 'false', 'saml.artifact.binding': 'true', 'saml_force_name_id_format': 'false',
                        'saml_name_id_format': 'username', 'saml_assertion_consumer_url_artifact': ACS}}
    _, found = R.setup_realm.call('GET', f'/admin/realms/msc-study/clients?clientId={ENTITY}', token=tok)
    if found: st, _ = R.setup_realm.call('PUT', f'/admin/realms/msc-study/clients/{found[0]["id"]}', c, tok)
    else: st, _ = R.setup_realm.call('POST', '/admin/realms/msc-study/clients', c, tok)
    assert st in (201, 204), st

def logger_config(name):
    cfg = R.saml_logger_config(name, PORT, '/login.php', ACS_PATH, '/app.php')
    for e in cfg['endpoints']:
        if e['actor'] == 'SP' and e['path'] == ACS_PATH: e['methods'] = ['GET', 'POST']; e.pop('contentTypes', None)
    cfg['endpoints'] += [{'actor': 'IdP', 'host': 'localhost:8080', 'path': '/realms/msc-study/protocol/saml/resolve', 'methods': ['POST']},
                         {'actor': 'IdP', 'host': 'localhost:8703', 'path': '/sso', 'methods': ['GET']},
                         {'actor': 'IdP', 'host': 'localhost:8704', 'path': '/ars', 'methods': ['POST']}]
    cfg['labels'] = [l for l in cfg['labels'] if l['label'] not in ('SAMLResponse', 'ACS')] + [
        {'label': 'Artifact', 'generic': 'Response', 'path': '/realms/msc-study/login-actions/authenticate', 'requiredParams': ['SAMLart']},
        {'label': 'Artifact', 'generic': 'Response', 'path': '/realms/msc-study/protocol/saml', 'requiredParams': ['SAMLart']},
        {'label': 'Artifact', 'generic': 'Response', 'path': '/sso', 'requiredParams': ['SAMLart']},
        {'label': 'ACS', 'generic': 'Request', 'path': ACS_PATH, 'mandatoryParams': ['SAMLart']},
        {'label': 'ArtifactResolve', 'generic': 'Request', 'path': '/realms/msc-study/protocol/saml/resolve', 'requiredParams': ['Artifact']},
        {'label': 'ArtifactResponse', 'generic': 'Response', 'path': '/realms/msc-study/protocol/saml/resolve', 'requiredParams': ['ArtifactResponseID']},
        {'label': 'ArtifactResolve', 'generic': 'Request', 'path': '/ars', 'requiredParams': ['Artifact']},
        {'label': 'ArtifactResponse', 'generic': 'Response', 'path': '/ars', 'requiredParams': ['ArtifactResponseID']}]
    cfg['metadata'] += ['SAMLart', 'Artifact', 'EmbeddedMessage', 'ArtifactResponseID', 'ArtifactResponseInResponseTo', 'ArtifactResponseIssuer']
    cfg['tls'] = {'keystore': os.path.join(IDPDIR, 'logger.p12'), 'trust': os.path.join(IDPDIR, 'cert.pem')}
    return cfg

class Container:
    def __init__(self, name): self.name = name
    def terminate(self): subprocess.run(['docker', 'rm', '-f', self.name], capture_output=True)

def run(n, rel, sc):
    d = os.path.join(R.ROOT, R.RUNS, n); os.makedirs(d, exist_ok=True)
    for f in ('events.jsonl', 'idp-events.json', 'browser.log'):
        if os.path.exists(os.path.join(d, f)): os.remove(os.path.join(d, f))
    json.dump(logger_config(n), open(os.path.join(d, 'config.json'), 'w'), indent=1)
    for p in (8081, 8082, PORT, 8703, 8704): R.kill_port(p)
    subprocess.run(['docker', 'rm', '-f', 'msc-unseen-art'], capture_output=True)
    time.sleep(1)
    proxy = subprocess.Popen([R.JAVA, '-cp', R.JAR, 'eu.fbk.msclogger.StandaloneProxy', f'{R.RUNS}/{n}/config.json'], cwd=R.ROOT,
                             env=dict(os.environ, MSC_LOGGER_TLS_PASSWORD=T.secret()), stdout=open(os.path.join(d, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)
    idp = subprocess.Popen([sys.executable, os.path.join(IDPDIR, 'attacker_idp.py'), ENTITY, ACS], stdout=open(os.path.join(d, 'idp-b.log'), 'w'), stderr=subprocess.STDOUT)
    subprocess.run(['docker', 'run', '-d', '--name', 'msc-unseen-art', '-p', f'{PORT}:5080', '-v', os.path.join(R.ROOT, TREES[rel]) + ':/app', '-w', '/app',
                    'msc-unseen-php-soap:8.3', 'php', '-S', '0.0.0.0:5080', '-t', 'public'], capture_output=True)
    sp = Container('msc-unseen-art'); R.wait(PORT, tries=120); time.sleep(1.5)
    tr = ['artifact'] if sc == 'conforming' else ['idp-artifact', 'http://localhost:8703/sso?' + R.urllib.parse.urlencode({'acs': ACS, 'RelayState': f'http://localhost:{PORT}/app.php'})]
    out = subprocess.run([R.DRIVER_PY, R.SAML_BROWSER, '--proxy', 'http://127.0.0.1:8081'] + SP + ['--transform'] + tr, capture_output=True, text=True, timeout=180)
    open(os.path.join(d, 'browser.log'), 'w').write(out.stdout + out.stderr[-1500:])
    open(os.path.join(d, 'sp.log'), 'w').write(subprocess.run(['docker', 'logs', 'msc-unseen-art'], capture_output=True, text=True).stderr[-6000:])
    json.dump([], open(os.path.join(d, 'idp-events.json'), 'w'))
    sp.terminate(); idp.terminate(); proxy.terminate()
    for p in (8081, 8082, PORT, 8703, 8704): R.kill_port(p)

def models():
    m = json.load(open(os.path.join(R.TOOL, 'config', 'reference-saml-sso-artifact.json')))
    for c in m['constraints']:
        if c['id'] in ('C1', 'C6'): c['values'] = [ACS]
        if c['id'] == 'C5': c['values'] = [ENTITY]
    fp = lambda pem: R.hashlib.sha256(R.base64.b64decode(''.join(l for l in pem.splitlines() if 'CERTIFICATE' not in l))).hexdigest()
    m['trustedSigners'] = {A: [R.signer('msc-study')[1]], B: [fp(open(os.path.join(IDPDIR, 'cert.pem')).read())]}   # deployment configuration
    p = os.path.join(R.ROOT, R.MODELS, SLUG + '.json'); json.dump(m, open(p, 'w'), indent=1)
    return p, p

R.check_frozen()
subprocess.run(['sh', os.path.join(IDPDIR, 'gen_cert.sh')], check=True, capture_output=True)
for rel in TREES: subprocess.run([sys.executable, os.path.join(IDPDIR, 'configure_sp.py'), os.path.join(R.ROOT, TREES[rel]), KIND], check=True)
keycloak_client()
reps = 1 if '--smoke' in sys.argv else R.REPS
for rel in TREES:
    for sc in SCENARIOS:
        for k in range(1, reps + 1):
            n = f'{SLUG}-{rel}-{sc}-{k}'
            if '--reuse' in sys.argv and os.path.exists(os.path.join(R.ROOT, R.RUNS, n, 'idp-events.json')): continue
            run(n, rel, sc)
strict, relaxed = models()
R.summarize(SLUG, list(TREES), SCENARIOS, strict, relaxed, 'C23')
