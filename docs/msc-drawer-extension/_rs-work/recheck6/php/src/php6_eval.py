"""recheck6 case 14 (onelogin/php-saml GHSA-5j8p-438x-rgg5 -> robrichards/xmlseclibs CVE-2025-66578 void
canonicalization): record genuine logins and the void-canon attack through the MSC Logger (shipped reference
jar) and check against the shipped SAML model fitted only in deployment values. Self-contained IdP (throwaway
key shared with the ruby case at ../../ruby/src/idp). No Keycloak. Ports 12180/12181 (proxy) / 12182 (SP app).
Releases are image tags: aff = php-saml 4.3.0 + xmlseclibs 3.1.3 ; fix = php-saml 4.3.1 + xmlseclibs 3.1.4.
Usage: php6_eval.py aff fix"""
import json, os, re, subprocess, sys, time, hashlib, base64

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.environ.get('MIG_REPO') or os.path.abspath(os.path.join(HERE, *(['..'] * 6)))
TOOLCFG = os.path.join(REPO, 'frontend', 'msc-logger-2')
JAR = os.environ.get('MSC_JAR') or os.path.join(TOOLCFG, 'msc-logger-2.jar')
JAVA = os.path.join(subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
DRIVER_PY = os.path.join(REPO, 'docs', 'msc-drawer-conformance-clients', '.venv', 'bin', 'python')
IDPDIR = os.path.abspath(os.path.join(HERE, '..', '..', 'ruby', 'src', 'idp'))

ISSUER = 'http://msc-idp-recheck6/metadata'
IDP_SSO = 'http://msc-idp-recheck6/sso'
P_BROWSER, P_CLIENT, P_APP = 12180, 12181, 12182
ACS = f'http://localhost:{P_APP}/acs'
SP_ENTITY = f'http://localhost:{P_APP}/metadata'
CONTAINER = 'msc-rc6-php'
REPS = int(os.environ.get('RS_REPS', '5'))
RUNS = os.path.join(HERE, os.environ.get('RS_RUNS', 'case14'))

def sha(p): return hashlib.sha256(open(p, 'rb').read()).hexdigest()
def cert_der_b64():
    return base64.b64encode(subprocess.run(['openssl', 'x509', '-in', os.path.join(IDPDIR, 'idp.crt'),
                                             '-outform', 'DER'], capture_output=True).stdout).decode()
def signer_fp(): return hashlib.sha256(base64.b64decode(cert_der_b64())).hexdigest()

def build_model():
    m = json.load(open(os.path.join(TOOLCFG, 'config', 'reference-saml-sso.json')))
    for c in m['constraints']:
        if c['id'] == 'S1': c['values'] = [ACS]
        if c['id'] == 'S20': c['map'] = {IDP_SSO: ISSUER}
    m['trustedSigners'] = {ISSUER: [signer_fp()]}
    md = os.path.join(HERE, 'models'); os.makedirs(md, exist_ok=True)
    p = os.path.join(md, 'reference-saml-sso.deploy.json'); json.dump(m, open(p, 'w'), indent=1)
    return p

def logger_config(name):
    cfg = json.load(open(os.path.join(REPO, 'docs', 'msc-drawer-conformance-saml', 'config', 'saml-keycloak.json')))
    cfg['sessionId'] = 'rc6php-' + name; cfg['webapp'] = ''; cfg['eventLog'] = 'events.jsonl'
    cfg['listeners'] = {str(P_BROWSER): 'User-Agent', str(P_CLIENT): 'SP'}
    cfg['endpoints'] = [
        {'actor': 'SP', 'host': f'localhost:{P_APP}', 'path': '/login', 'methods': ['GET']},
        {'actor': 'SP', 'host': f'localhost:{P_APP}', 'path': '/acs', 'methods': ['POST'],
         'contentTypes': ['application/x-www-form-urlencoded']},
        {'actor': 'SP', 'host': f'localhost:{P_APP}', 'path': '/app', 'methods': ['GET']}]
    cfg['labels'] = [
        {'label': 'ACS', 'generic': 'Request', 'path': '/acs', 'mandatoryParams': ['SAMLResponse']},
        {'label': 'SAMLResponse', 'generic': 'Response', 'path': '/acs', 'requiredParams': ['SAMLResponse']},
        {'label': 'AppAccess', 'generic': 'Request', 'path': '/app'},
        {'label': 'LoginInit', 'generic': 'Request', 'path': '/login'},
        {'label': 'AuthnRedirect', 'generic': 'Response', 'path': '/login', 'requiredParams': ['SAMLRequest']}]
    cfg['metadata'] = cfg['metadata'] + ['SignedSubjectNameID', 'username']
    return cfg

def start_proxy(run_dir, cfg):
    json.dump(cfg, open(os.path.join(run_dir, 'config.json'), 'w'), indent=1)
    return subprocess.Popen([JAVA, '-cp', JAR, 'eu.fbk.msclogger.StandaloneProxy', 'config.json'], cwd=run_dir,
                            stdout=open(os.path.join(run_dir, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)

def start_sp(tag):
    subprocess.run(['docker', 'rm', '-f', CONTAINER], capture_output=True)
    a = ['docker', 'run', '-d', '--name', CONTAINER, '-p', f'127.0.0.1:{P_APP}:12182',
         '-e', f'IDP_ENTITY={ISSUER}', '-e', f'IDP_SSO={IDP_SSO}', '-e', f'IDP_CERT={cert_der_b64()}',
         '-e', f'SP_ENTITY={SP_ENTITY}', '-e', f'ACS_URL={ACS}', f'msc-recheck6-php:{tag}']
    r = subprocess.run(a, capture_output=True, text=True); assert r.returncode == 0, r.stderr

def stop_sp(): subprocess.run(['docker', 'rm', '-f', CONTAINER], capture_output=True)

def wait_app():
    import urllib.request, urllib.error
    for _ in range(90):
        try: urllib.request.urlopen(f'http://127.0.0.1:{P_APP}/app', timeout=2); return
        except urllib.error.HTTPError: return
        except Exception: time.sleep(0.5)

def checker(model, events_abs, out_abs):
    subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', model, events_abs, '--json', out_abs],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    rep = json.load(open(out_abs)); rep = rep[0] if isinstance(rep, list) else rep
    json.dump(rep, open(out_abs, 'w'), indent=1); return rep

def fails(rep): return sorted({c['id'] for c in rep.get('constraints', []) if c.get('status') == 'fail'})

def one_run(tag, scenario, n, model):
    name = f'{tag}-{scenario}-{n}'; d = os.path.join(RUNS, name); os.makedirs(d)
    events = os.path.join(d, 'events.jsonl')
    proxy = start_proxy(d, logger_config(name)); time.sleep(1.5)
    try:
        start_sp(tag); wait_app(); time.sleep(1)
        mode = 'void' if scenario == 'attack' else 'conforming'
        cmd = [DRIVER_PY, os.path.join(HERE, 'driverphp.py'), '--proxy', f'http://127.0.0.1:{P_BROWSER}',
               '--sp', f'http://localhost:{P_APP}', '--acs', '/acs', '--app', '/app', '--login', '/login',
               '--audience', SP_ENTITY, '--issuer', ISSUER, '--builder', f'msc-recheck6-php:{tag}', '--mode', mode]
        o = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        log = o.stdout + o.stderr[-800:]; open(os.path.join(d, 'browser.log'), 'w').write(log)
    finally:
        stop_sp(); proxy.terminate(); proxy.wait(timeout=20)
    time.sleep(1)
    rep = checker(model, events, os.path.join(d, 'checker-report.json'))
    rep['run'] = name; rep['jar_sha256'] = sha(JAR); json.dump(rep, open(os.path.join(d, 'checker-report.json'), 'w'), indent=1)
    oc = [l for l in log.splitlines() if l.startswith('outcome:')]
    print(f'  {name}: fails={fails(rep)} | {oc[-1][:95] if oc else log[-95:]}', flush=True)

if __name__ == '__main__':
    for p in (P_BROWSER, P_CLIENT, P_APP):
        busy = subprocess.run(['lsof', '-ti', f'tcp:{p}', '-sTCP:LISTEN'], capture_output=True, text=True).stdout.strip()
        assert not busy, f'port {p} busy'
    print('jar sha256:', sha(JAR)); print('signer_fp:', signer_fp())
    model = build_model(); print('model:', model)
    for tag in sys.argv[1:]:
        print(f'== release {tag} ==', flush=True)
        for sc in ('conforming', 'attack'):
            for n in range(1, REPS + 1):
                one_run(tag, sc, n, model)
