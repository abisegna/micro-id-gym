"""WS-Federation SP (passport-wsfed-saml2) measured runs through the reference MSC Logger, runA56.
Harness reused from ../../saml-node2/case4 (same IdP, SP app, driver). Ports 11750 (proxy/User-Agent),
11751 (SP), 11752 (Node IdP). Model: shipped reference-wsfed-sso.json (W1-W7), fitted (W1=SP reply URL,
W2=IdP issuer, trustedSigners=SHA-256 of the IdP cert). No model/Logger/Checker/jar change.
Per release: 5 conforming + 5 attack, consecutive, no retry, no overwrite.
Usage: python3 wsfed_eval.py --attack "sig-object alice" --releases 4.6.3 4.6.4 --tag g8gqj [--reps 5] [--runs-dir runs-x]
Node_modules trees: $RS_SC/pkgs/wsfed-<rel>/node_modules, $RS_SC/pkgs/wsfed-idp/node_modules."""
import argparse, base64, hashlib, json, os, subprocess, time, urllib.request, urllib.error
HERE = os.path.dirname(os.path.abspath(__file__))
EXT = os.path.abspath(os.path.join(HERE, '..', '..', '..'))      # docs/msc-drawer-extension
ROOT = os.path.dirname(os.path.dirname(EXT))                     # micro-id-gym
TOOL = os.path.join(ROOT, 'frontend', 'msc-logger-2')
JAR = os.path.join(TOOL, 'msc-logger-2.jar')
JAVA = os.path.join(subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
SC = os.environ['RS_SC']
DRIVER_PY = os.environ.get('DRIVER_PY', os.path.join(os.path.dirname(EXT), 'msc-drawer-conformance-clients', '.venv', 'bin', 'python'))
DRIVER = os.path.join(HERE, 'driver', 'wsfed_browser.py')
P_PROXY, P_SP, P_IDP = 11750, 11751, 11752
WTREALM = 'urn:msc-rs-runa56-wsfed-sp'
ISSUER = 'http://localhost:%d/wsfed' % P_IDP
IDP_WSFED = ISSUER
ACS = 'http://localhost:%d/acs' % P_SP
IDP_C, SP_C = 'msc-rs-runa56-wsfed-idp', 'msc-rs-runa56-wsfed-sp'


def sha(p): return hashlib.sha256(open(p, 'rb').read()).hexdigest()


def wait_http(port, path='/', tries=120):
    for _ in range(tries):
        try:
            urllib.request.urlopen('http://127.0.0.1:%d%s' % (port, path), timeout=2); return True
        except urllib.error.HTTPError:
            return True
        except Exception:
            time.sleep(0.5)
    return False


def start_idp():
    subprocess.run(['docker', 'rm', '-f', IDP_C], capture_output=True)
    a = ['docker', 'run', '-d', '--name', IDP_C, '-p', '127.0.0.1:%d:%d' % (P_IDP, P_IDP),
         '-v', os.path.join(HERE, 'idp', 'idp.js') + ':/app/app.js:ro',
         '-v', os.path.join(SC, 'pkgs', 'wsfed-idp', 'node_modules') + ':/app/node_modules', '-w', '/app',
         '-e', 'PORT=%d' % P_IDP, '-e', 'ISSUER=' + ISSUER, '-e', 'TEST_USER=honest-user',
         'node:24-bookworm', 'node', 'app.js']
    r = subprocess.run(a, capture_output=True, text=True); assert r.returncode == 0, r.stderr
    assert wait_http(P_IDP, '/idp-cert'), 'IdP did not start'
    pem = urllib.request.urlopen('http://127.0.0.1:%d/idp-cert' % P_IDP, timeout=5).read().decode()
    return ''.join(l for l in pem.splitlines() if 'CERTIFICATE' not in l).strip()


def start_sp(rel, idp_cert_b64):
    subprocess.run(['docker', 'rm', '-f', SP_C], capture_output=True)
    env = {'PORT': str(P_SP), 'WTREALM': WTREALM, 'IDP_WSFED': IDP_WSFED, 'ACS': ACS, 'IDP_CERT': idp_cert_b64,
           'APP_SECRET': os.urandom(8).hex()}
    a = ['docker', 'run', '-d', '--name', SP_C, '-p', '127.0.0.1:%d:%d' % (P_SP, P_SP),
         '-v', os.path.join(HERE, 'sp', os.environ.get('SP_APP', 'app.js')) + ':/app/app.js:ro',
         '-v', os.path.join(SC, 'pkgs', 'wsfed-' + rel, 'node_modules') + ':/app/node_modules', '-w', '/app']
    for k, v in env.items(): a += ['-e', '%s=%s' % (k, v)]
    r = subprocess.run(a + ['node:24-bookworm', 'node', 'app.js'], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert wait_http(P_SP, '/app'), 'SP did not start: ' + subprocess.run(['docker', 'logs', SP_C], capture_output=True, text=True).stdout[-800:]


def stop_sp(): subprocess.run(['docker', 'rm', '-f', SP_C], capture_output=True)


def build_model(idp_cert_b64):
    m = json.load(open(os.path.join(TOOL, 'config', 'reference-wsfed-sso.json')))
    fp = hashlib.sha256(base64.b64decode(idp_cert_b64)).hexdigest()
    for c in m['constraints']:
        if c['id'] == 'W1': c['values'] = [ACS]
        if c['id'] == 'W2': c['values'] = [ISSUER]
    m['trustedSigners'] = {ISSUER: [fp]}
    d = os.path.join(HERE, 'models'); os.makedirs(d, exist_ok=True)
    p = os.path.join(d, 'reference-wsfed-sso-fitted.json')
    json.dump(m, open(p, 'w'), indent=1)
    return p


def logger_config(name):
    return {
        'protocol': 'WSFED', 'sessionId': 'rs-wsfed-' + name, 'webapp': '', 'eventLog': 'events.jsonl',
        'keepAnomalous': True, 'defaultSource': 'User-Agent', 'listeners': {str(P_PROXY): 'User-Agent'},
        'redact': ['wresult'],
        'endpoints': [
            {'actor': 'IdP', 'host': 'localhost:%d' % P_IDP, 'path': '/wsfed', 'methods': ['GET']},
            {'actor': 'SP', 'host': 'localhost:%d' % P_SP, 'path': '/login', 'methods': ['GET']},
            {'actor': 'SP', 'host': 'localhost:%d' % P_SP, 'path': '/acs', 'methods': ['POST'],
             'contentTypes': ['application/x-www-form-urlencoded']},
            {'actor': 'SP', 'host': 'localhost:%d' % P_SP, 'path': '/app', 'methods': ['GET']}],
        'labels': [
            {'label': 'LoginInit', 'generic': 'Request', 'path': '/login'},
            {'label': 'WsfedRequest', 'generic': 'Request', 'path': '/wsfed', 'mandatoryParams': ['wtrealm', 'wreply']},
            {'label': 'WsfedResponse', 'generic': 'Response', 'path': '/wsfed', 'requiredParams': ['wresult']},
            {'label': 'WsfedACS', 'generic': 'Request', 'path': '/acs', 'mandatoryParams': ['wresult']},
            {'label': 'AppAccess', 'generic': 'Request', 'path': '/app'}],
        'metadata': ['wa', 'wtrealm', 'wctx', 'wreply', 'wresult', 'SAMLMessage', 'Issuer', 'Audience',
                     'SignedSubjectNameID', 'username'],
    }


def start_proxy(run_dir, cfg):
    json.dump(cfg, open(os.path.join(run_dir, 'config.json'), 'w'), indent=1)
    return subprocess.Popen([JAVA, '-cp', JAR, 'eu.fbk.msclogger.StandaloneProxy', os.path.join(run_dir, 'config.json')],
                            cwd=run_dir, stdout=open(os.path.join(run_dir, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)


def checker(model, events, out):
    subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', model, events, '--json', out],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    rep = json.load(open(out)); rep = rep[0] if isinstance(rep, list) else rep
    json.dump(rep, open(out, 'w'), indent=1)
    return rep


def fails(rep): return sorted({c['id'] for c in rep.get('constraints', []) if c.get('status') == 'fail'})
def viol(rep): return sorted({str(v.get('code')) for v in rep.get('violations', [])})


def one_run(model, rundir, name, transform):
    d = os.path.join(rundir, name); os.makedirs(d)
    events = os.path.join(d, 'events.jsonl')
    proxy = start_proxy(d, logger_config(name)); time.sleep(1.5)
    log = ''
    try:
        cmd = [DRIVER_PY, DRIVER, '--proxy', 'http://127.0.0.1:%d' % P_PROXY, '--sp', 'http://localhost:%d' % P_SP,
               '--idp', IDP_WSFED, '--acs', '/acs', '--app', '/app', '--login', '/login', '--audience', WTREALM,
               '--transform'] + transform.split()
        o = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        log = o.stdout + '\n' + o.stderr[-1500:]
        open(os.path.join(d, 'browser.log'), 'w').write(log)
    finally:
        proxy.terminate(); proxy.wait(timeout=20)
    time.sleep(1)
    rep = checker(model, events, os.path.join(d, 'checker-report.json'))
    rep['run'] = name
    json.dump(rep, open(os.path.join(d, 'checker-report.json'), 'w'), indent=1)
    oc = [l for l in log.splitlines() if l.startswith('outcome:')]
    print('  %-30s fails=%s viol=%s | %s' % (name, fails(rep), viol(rep), oc[-1][:110] if oc else log.strip()[-110:]), flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--attack', required=True); ap.add_argument('--releases', nargs='+', required=True)
    ap.add_argument('--reps', type=int, default=5); ap.add_argument('--runs-dir', default='runs')
    ap.add_argument('--only', choices=['conforming', 'attack'], default=None); ap.add_argument('--tag', default='')
    args = ap.parse_args()
    print('jar prefix', sha(JAR)[:16], flush=True)
    for p in (P_PROXY, P_SP, P_IDP):
        busy = subprocess.run(['lsof', '-ti', 'tcp:%d' % p, '-sTCP:LISTEN'], capture_output=True, text=True).stdout.strip()
        assert not busy, 'port %d busy' % p
    rundir = os.path.join(HERE, args.runs_dir); os.makedirs(rundir, exist_ok=True)
    try:
        cert = start_idp(); model = build_model(cert)
        print('idp cert sha256', hashlib.sha256(base64.b64decode(cert)).hexdigest()[:16], flush=True)
        for rel in args.releases:
            print('== release %s ==' % rel, flush=True)
            start_sp(rel, cert)
            for sc, tf in (('conforming', 'none'), ('attack', args.attack)):
                if args.only and args.only != sc: continue
                for n in range(1, args.reps + 1):
                    one_run(model, rundir, '%s%s-%s-%d' % (rel, args.tag, sc, n), tf)
            stop_sp()
    finally:
        stop_sp(); subprocess.run(['docker', 'rm', '-f', IDP_C], capture_output=True)


if __name__ == '__main__':
    main()
