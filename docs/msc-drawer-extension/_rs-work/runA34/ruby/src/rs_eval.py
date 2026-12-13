"""Record ruby-saml SAML logins/attacks through the MSC Logger (reference jar) and check against the shipped
SAML model fitted to this deployment (S1 ACS, S20 issuer map, trustedSigners), nothing else changed.
Ports: proxy 9940 (User-Agent) / 9941 (SP); SP app 9942. One run per (release, scenario, n).
Usage: RS_REPS=5 rs_eval.py <releases...> ; scenarios = conforming, attack.
Env: RS_TEST_PW (test-user password), RS_RUNS (dir, default runs45409), RS_TRANSFORM (wrap45409|wrapdiff),
     RS_BUILDER_IMG (image used to build the attack payload)."""
import json, os, re, subprocess, sys, time, hashlib, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
# REPO (the micro-id-gym checkout) derived from this file's location (…/docs/msc-drawer-extension/_rs-work/
# saml-ruby/src/rs_eval.py → 6 levels up), or overridden with env MIG_REPO.
REPO = os.environ.get('MIG_REPO') or os.path.abspath(os.path.join(HERE, *(['..'] * 5)))
TOOLCFG = os.path.join(REPO, 'frontend', 'msc-logger-2')
JAR = os.path.join(TOOLCFG, 'msc-logger-2.jar')
JAVA = os.path.join(subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
DRIVER_PY = os.path.join(REPO, 'docs', 'msc-drawer-conformance-clients', '.venv', 'bin', 'python')
REALM = 'msc-rs-runA34'
KC = 'http://localhost:8080'
ISSUER = f'{KC}/realms/{REALM}'
SSO = f'{ISSUER}/protocol/saml'
LOGINACT = f'/realms/{REALM}/login-actions/authenticate'
SAMLPATH = f'/realms/{REALM}/protocol/saml'
CID = 'msc-rs-runA34-sp'
P_BROWSER, P_CLIENT, P_APP = 11700, 11701, 11702
ACS = f'http://localhost:{P_APP}/acs'
VICTIM = 'victim-impersonated'
CONTAINER = 'msc-rs-runa34-sp'
REPS = int(os.environ.get('RS_REPS', '5'))
RUNS = os.path.join(HERE, os.environ.get('RS_RUNS', 'runs45409'))
TRANSFORM = os.environ.get('RS_TRANSFORM', 'wrap45409')
BUILDER = os.environ.get('RS_BUILDER_IMG', 'msc-runa34-sp:1.16.0')


def sha(p): return hashlib.sha256(open(p, 'rb').read()).hexdigest()

def idp_cert_b64():
    x = urllib.request.urlopen(f'{SSO}/descriptor', timeout=10).read().decode()
    return re.findall(r'X509Certificate>([^<]+)<', x)[0]

def signer_fp():
    import base64
    return hashlib.sha256(base64.b64decode(idp_cert_b64())).hexdigest()

def build_model():
    m = json.load(open(os.path.join(TOOLCFG, 'config', 'reference-saml-sso.json')))
    for c in m['constraints']:
        if c['id'] == 'S1':
            c['values'] = [ACS]
        if c['id'] == 'S20':
            c['map'] = {SSO: ISSUER}
    m['trustedSigners'] = {ISSUER: [signer_fp()]}
    md = os.path.join(HERE, 'models'); os.makedirs(md, exist_ok=True)
    p = os.path.join(md, 'reference-saml-sso.deploy.json'); json.dump(m, open(p, 'w'), indent=1)
    return p

def logger_config(name, events_rel):
    cfg = json.load(open(os.path.join(REPO, 'docs', 'msc-drawer-conformance-saml', 'config', 'saml-keycloak.json')))
    cfg['sessionId'] = 'rs-' + name
    cfg['webapp'] = ''
    cfg['eventLog'] = events_rel
    cfg['listeners'] = {str(P_BROWSER): 'User-Agent', str(P_CLIENT): 'SP'}
    cfg['endpoints'] = [
        {'actor': 'IdP', 'host': 'localhost:8080', 'path': SAMLPATH, 'methods': ['GET', 'POST']},
        {'actor': 'IdP', 'host': 'localhost:8080', 'path': LOGINACT, 'methods': ['POST'],
         'contentTypes': ['application/x-www-form-urlencoded']},
        {'actor': 'SP', 'host': f'localhost:{P_APP}', 'path': '/login', 'methods': ['GET']},
        {'actor': 'SP', 'host': f'localhost:{P_APP}', 'path': '/acs', 'methods': ['POST'],
         'contentTypes': ['application/x-www-form-urlencoded']},
        {'actor': 'SP', 'host': f'localhost:{P_APP}', 'path': '/app', 'methods': ['GET']}]
    cfg['labels'] = [
        {'label': 'AuthnRequest', 'generic': 'Request', 'path': SAMLPATH,
         'requiredParams': ['SAMLRequest'], 'mandatoryParams': ['ID', 'Issuer']},
        {'label': 'SAMLResponse', 'generic': 'Response', 'path': LOGINACT, 'requiredParams': ['SAMLResponse']},
        {'label': 'SAMLResponse', 'generic': 'Response', 'path': SAMLPATH, 'requiredParams': ['SAMLResponse']},
        {'label': 'ACS', 'generic': 'Request', 'path': '/acs', 'mandatoryParams': ['SAMLResponse']},
        {'label': 'AppAccess', 'generic': 'Request', 'path': '/app'},
        {'label': 'LoginInit', 'generic': 'Request', 'path': '/login'},
        {'label': 'AuthnRedirect', 'generic': 'Response', 'path': '/login', 'requiredParams': ['SAMLRequest']}]
    cfg['metadata'] = cfg['metadata'] + ['SignedSubjectNameID', 'username']
    return cfg

def start_proxy(run_dir, cfg):
    cfgp = os.path.join(run_dir, 'config.json'); json.dump(cfg, open(cfgp, 'w'), indent=1)
    return subprocess.Popen([JAVA, '-cp', JAR, 'eu.fbk.msclogger.StandaloneProxy', 'config.json'], cwd=run_dir,
                            stdout=open(os.path.join(run_dir, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)

def start_sp(rel):
    subprocess.run(['docker', 'rm', '-f', CONTAINER], capture_output=True)
    a = ['docker', 'run', '-d', '--name', CONTAINER, '-p', f'127.0.0.1:{P_APP}:{P_APP}',
         '-e', f'CID={CID}', '-e', f'IDP_SSO={SSO}', '-e', f'ACS={ACS}', '-e', f'IDP_CERT={idp_cert_b64()}',
         '-e', f'PORT={P_APP}', '-e', 'APP_SECRET=' + os.urandom(6).hex(), f'msc-runa34-sp:{rel}', 'ruby', '/app/app.rb']
    r = subprocess.run(a, capture_output=True, text=True); assert r.returncode == 0, r.stderr

def stop_sp():
    subprocess.run(['docker', 'rm', '-f', CONTAINER], capture_output=True)

def wait_app():
    import urllib.error
    for _ in range(90):
        try:
            urllib.request.urlopen(f'http://127.0.0.1:{P_APP}/app', timeout=2); return True
        except urllib.error.HTTPError:
            return True
        except Exception:
            time.sleep(0.5)
    return False

def checker(model, events_abs, out_abs):
    subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', model, events_abs, '--json', out_abs],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    rep = json.load(open(out_abs)); rep = rep[0] if isinstance(rep, list) else rep
    json.dump(rep, open(out_abs, 'w'), indent=1); return rep

def fails(rep): return sorted({c['id'] for c in rep.get('constraints', []) if c.get('status') == 'fail'})

def one_run(rel, scenario, n, model):
    name = f'{rel}-{scenario}-{n}'; d = os.path.join(RUNS, name); os.makedirs(d)
    events = os.path.join(d, 'events.jsonl')
    cfg = logger_config(name, 'events.jsonl')
    proxy = start_proxy(d, cfg); time.sleep(1.5)
    env = dict(os.environ); env['RS_BUILDER_IMG'] = BUILDER
    try:
        start_sp(rel); wait_app(); time.sleep(1)
        tf = ['none'] if scenario == 'conforming' else [TRANSFORM, VICTIM]
        cmd = [DRIVER_PY, os.path.join(HERE, 'driver.py'), '--proxy', f'http://127.0.0.1:{P_BROWSER}',
               '--sp', f'http://localhost:{P_APP}', '--acs', '/acs', '--app', '/app', '--login', '/login',
               '--audience', CID, '--transform'] + tf
        o = subprocess.run(cmd, capture_output=True, text=True, timeout=180, env=env)
        log = o.stdout + o.stderr[-800:]; open(os.path.join(d, 'browser.log'), 'w').write(log)
    finally:
        stop_sp(); proxy.terminate(); proxy.wait(timeout=20)
    time.sleep(1)
    rep = checker(model, events, os.path.join(d, 'checker-report.json'))
    rep['run'] = name; json.dump(rep, open(os.path.join(d, 'checker-report.json'), 'w'), indent=1)
    oc = [l for l in log.splitlines() if l.startswith('outcome:')]
    print(f'  {name}: fails={fails(rep)} | {oc[-1][:95] if oc else log[-95:]}', flush=True)

if __name__ == '__main__':
    for p in (P_BROWSER, P_CLIENT, P_APP):
        busy = subprocess.run(['lsof', '-ti', f'tcp:{p}', '-sTCP:LISTEN'], capture_output=True, text=True).stdout.strip()
        assert not busy, f'port {p} busy'
    print('jar sha256:', sha(JAR))
    model = build_model()
    print('model:', model, '| transform:', TRANSFORM, '| builder:', BUILDER)
    for rel in sys.argv[1:]:
        print(f'== release {rel} ==', flush=True)
        for sc in ('conforming', 'attack'):
            for n in range(1, REPS + 1):
                one_run(rel, sc, n, model)
