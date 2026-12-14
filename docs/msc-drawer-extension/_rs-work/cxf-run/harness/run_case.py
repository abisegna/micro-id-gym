"""Runs one case: for each release (affected, fixed) starts the SP (sp.sh start), then 5 conforming and 5 attack
logins through the reference Logger proxy (listener 10030), checks each recording with the reference Checker, and
stops the SP (sp.sh stop). Writes runs/<release>-<scenario>-<n>/ (config.json, events.jsonl, checker-report.json,
driver.log) and summary.json in the case directory. Genuine and attack SAMLResponses go to the scratchpad only.
Usage: run_case.py <case-dir> [--only affected|fixed]"""
import json, os, socket, subprocess, sys, time, shutil
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, *['..'] * 5))
JAR = os.path.join(REPO, 'frontend', 'msc-logger-2', 'msc-logger-2.jar')  # the shipped jar, not a copy
SCRATCH = os.environ['CXF_SCRATCH']  # private scratch dir, outside the repo (set by the caller)
PY = os.environ['CXF_PY']
DRIVER = os.path.join(HERE, 'saml_driver.py')
PROXY_PORT = 13977
SECRETS = os.path.join(SCRATCH, 'secrets', 'realm.env')
CERT = os.path.join(SCRATCH, 'secrets', 'idp-cert.der')
IDP = 'http://localhost:13980'
REALM = 'msc-rs-runa78'
LABELS_IDP = [
    {"label": "AuthnRequest", "generic": "Request", "path": f"/realms/{REALM}/protocol/saml", "requiredParams": ["SAMLRequest"], "mandatoryParams": ["ID", "Issuer"]},
    {"label": "SAMLResponse", "generic": "Response", "path": f"/realms/{REALM}/login-actions/authenticate", "requiredParams": ["SAMLResponse"]},
    {"label": "SAMLResponse", "generic": "Response", "path": f"/realms/{REALM}/protocol/saml", "requiredParams": ["SAMLResponse"]},
]
METADATA = ["SAMLRequest", "SAMLResponse", "RelayState", "SAMLMessage", "ID", "InResponseTo", "Destination",
            "AssertionConsumerServiceURL", "ProtocolBinding", "Issuer", "StatusCode", "Assertion", "Audience",
            "Recipient", "SubjectInResponseTo", "ResponseSignature", "AssertionSignature", "username", "SignedSubjectNameID"]


def logger_config(case, name):
    port, acs, app, login = case['port'], case['acs'], case['app'], case['login']
    return {
        "protocol": "SAML", "sessionId": name, "webapp": "", "eventLog": "events.jsonl", "keepAnomalous": True,
        "defaultSource": "User-Agent", "listeners": {str(PROXY_PORT): "User-Agent"},
        "endpoints": [
            {"actor": "IdP", "host": "localhost:13980", "path": f"/realms/{REALM}/protocol/saml", "methods": ["GET", "POST"]},
            {"actor": "IdP", "host": "localhost:13980", "path": f"/realms/{REALM}/login-actions/authenticate", "methods": ["POST"], "contentTypes": ["application/x-www-form-urlencoded"]},
            {"actor": "SP", "host": f"localhost:{port}", "path": login, "methods": ["GET"]},
            {"actor": "SP", "host": f"localhost:{port}", "path": acs, "methods": ["POST"], "contentTypes": ["application/x-www-form-urlencoded"]},
            {"actor": "SP", "host": f"localhost:{port}", "path": app, "methods": ["GET"]},
            {"actor": "SP", "host": f"localhost:{port}", "path": "/", "methods": ["GET"]},
        ],
        "labels": LABELS_IDP + [
            {"label": "ACS", "generic": "Request", "path": acs, "mandatoryParams": ["SAMLResponse"]},
            {"label": "AppAccess", "generic": "Request", "path": app},
            {"label": "LoginInit", "generic": "Request", "path": login},
            {"label": "AuthnRedirect", "generic": "Response", "path": login, "requiredParams": ["SAMLRequest"]},
        ],
        "metadata": METADATA,
    }


def port_open(port, timeout=90):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=1):
                return True
        except OSError:
            time.sleep(1)
    return False


def http_ready(port, timeout):
    import urllib.request, urllib.error
    end = time.time() + timeout
    while time.time() < end:
        try:
            urllib.request.urlopen(f'http://localhost:{port}/', timeout=3).read()
            return True
        except urllib.error.HTTPError:
            return True          # the application answers (e.g. 404 or 401)
        except Exception:
            time.sleep(2)
    return False


def sh(cmd, cwd=None):
    env = dict(os.environ, CXF_SCRATCH=SCRATCH)
    return subprocess.run(cmd, shell=True, cwd=cwd, capture_output=True, text=True, env=env)


def run_one(cd, case, rel, scen, n, model, attempts=3):
    """One login run; retried (up to attempts) when the driver did not complete (no OUTCOME line) -- the failed
    attempts are kept in driver.log.N of the run directory."""
    r = None
    for k in range(1, attempts + 1):
        r = run_once(cd, case, rel, scen, n, model)
        ok = r.get('outcome', 'OUTCOME none') != 'OUTCOME none' and 'error' not in r
        if ok: break
        d = os.path.join(cd, 'runs', f'{rel}-{scen}-{n}')
        if os.path.exists(os.path.join(d, 'driver.log')):
            os.replace(os.path.join(d, 'driver.log'), os.path.join(d, f'driver.log.attempt{k}'))
        print('  retry', rel, scen, n, 'attempt', k, 'failed', flush=True)
    r['attempts'] = k
    return r


def run_once(cd, case, rel, scen, n, model):
    name = f'{rel}-{scen}-{n}'
    rd = os.path.join(cd, 'runs', name)
    os.makedirs(rd, exist_ok=True)
    for f in ('events.jsonl', 'checker-report.json'):
        if os.path.exists(os.path.join(rd, f)): os.remove(os.path.join(rd, f))
    json.dump(logger_config(case, f'{case["case"]}-{name}'), open(os.path.join(rd, 'config.json'), 'w'), indent=1)
    sdir = os.path.join(SCRATCH, case['case'], 'genuine'); os.makedirs(sdir, exist_ok=True)
    proxy = subprocess.Popen(['java', '-cp', JAR, 'eu.fbk.msclogger.StandaloneProxy', 'config.json'], cwd=rd,
                             stdout=open(os.path.join(rd, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)
    try:
        if not port_open(PROXY_PORT, 30): raise RuntimeError('proxy did not start')
        tr = ['none'] if scen == 'conforming' else [case['attack'], case['victim']]
        cmd = [PY, DRIVER, '--secrets', SECRETS, '--sp', f'http://localhost:{case["port"]}', '--login', case['login'],
               '--acs', case['acs'], '--app', case['app'], '--proxy', f'http://127.0.0.1:{PROXY_PORT}',
               '--save', os.path.join(sdir, f'{name}-genuine.xml'), '--transform'] + tr
        d = subprocess.run(cmd, cwd=rd, capture_output=True, text=True, timeout=240)
        open(os.path.join(rd, 'driver.log'), 'w').write(d.stdout + d.stderr)
        outcome = [l for l in d.stdout.splitlines() if l.startswith('OUTCOME')]
        outcome = outcome[-1] if outcome else 'OUTCOME none'
        time.sleep(1)
    finally:
        proxy.terminate()
        try: proxy.wait(10)
        except subprocess.TimeoutExpired: proxy.kill()
    if not os.path.exists(os.path.join(rd, 'events.jsonl')):
        return {'run': name, 'outcome': outcome, 'error': 'no events.jsonl'}
    ck = sh(f'java -cp "{JAR}" eu.fbk.msclogger.conformance.Checker "{model}" events.jsonl --json checker-report.json', cwd=rd)
    if ck.returncode != 0 or not os.path.exists(os.path.join(rd, 'checker-report.json')):
        return {'run': name, 'outcome': outcome, 'error': 'checker failed: ' + ck.stderr[-300:]}
    rep = json.load(open(os.path.join(rd, 'checker-report.json')))
    if isinstance(rep, list): rep = rep[0]
    return {'run': name, 'outcome': outcome,
            'codes': sorted(v['code'] for v in rep.get('violations', [])),
            'status': {c['id']: c['status'] for c in rep.get('constraints', [])}}


def main():
    cd = os.path.abspath(sys.argv[1])
    only = sys.argv[sys.argv.index('--only') + 1] if '--only' in sys.argv else None
    case = json.load(open(os.path.join(cd, 'case.json')))
    model = os.path.join(cd, 'models', 'reference-saml-sso.deploy.json')
    summ = []
    for rel in ('affected', 'fixed'):
        if only and rel != only: continue
        sp = case['releases'][rel]
        print('start SP', rel, sp['label'], flush=True)
        st = sh(f'bash "{os.path.join(cd, "sp.sh")}" start {rel}', cwd=cd)
        print(st.stdout.strip(), st.stderr.strip()[-300:], flush=True)
        if not http_ready(case['port'], 180):
            summ.append({'release': rel, 'error': 'SP did not open its port'}); sh(f'bash "{os.path.join(cd, "sp.sh")}" stop {rel}', cwd=cd); continue
        for scen in ('conforming', 'attack'):
            for n in range(1, 6):
                r = run_one(cd, case, rel, scen, n, model)
                r.update({'release': rel, 'scenario': scen, 'n': n})
                summ.append(r)
                print(json.dumps(r)[:400], flush=True)
        st = sh(f'bash "{os.path.join(cd, "sp.sh")}" stop {rel}', cwd=cd)
        print('stop SP', rel, st.returncode, flush=True)
    path = os.path.join(cd, 'summary.json')
    old = json.load(open(path)) if os.path.exists(path) and only else []
    old = [x for x in old if x.get('release') not in [s.get('release') for s in summ]]
    json.dump(old + summ, open(path, 'w'), indent=1)
    print('wrote', path)


if __name__ == '__main__':
    main()
