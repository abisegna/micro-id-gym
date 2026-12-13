"""Fediz WS-Federation login CSRF (CVE-2017-7661 / CVE-2017-12631) against the W8/W9 model.
5 conforming + 5 attack per release, through the MSC Logger (HEAD src jar rebuilt with the W8 model). The RP is the
official Apache CXF Fediz springWebapp (Maven Central) on Tomcat 8.5/JDK8; the IdP is a local WS-Fed IdP that mints a
signed SAML 2.0 token (throwaway key). The model is reference-wsfed-sso.json with the deployment values substituted;
W8/W9 are verbatim from the shipped model. Verdicts are read from each run's checker-report.json.
Usage: eval.py <jar> <model-template> <scratch> <idp-cert.pem> <release-tag>
"""
import base64, hashlib, json, os, subprocess, sys, time, urllib.request, urllib.error
JAR, TMPL, F, CERT, REL = sys.argv[1:6]
VENV = os.path.join(F, 'venv', 'bin', 'python')
JAVA = os.path.join(subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
P_BROWSER, P_RP, P_IDP = 11205, 11200, 11210
RP = 'http://localhost:%d/fedizhelloworld' % P_RP
IDP = 'http://localhost:%d/wsfed' % P_IDP
WTREALM = 'urn:org:apache:cxf:fediz:fedizhelloworld'
RUNS = os.path.join(F, 'runs'); os.makedirs(RUNS, exist_ok=True)
MODEL = os.path.join(F, 'model-fediz.json')


def build_model():
    fp = hashlib.sha256(open(CERT, 'rb').read().decode().encode()).hexdigest()  # placeholder; replaced below
    pem = open(CERT).read()
    b64 = ''.join(l for l in pem.splitlines() if 'CERTIFICATE' not in l).strip()
    fp = hashlib.sha256(base64.b64decode(b64)).hexdigest()
    m = json.load(open(TMPL))
    for c in m['constraints']:
        if c['id'] == 'W1': c['values'] = [RP + '/j_spring_fediz_security_check']
        if c['id'] == 'W2': c['values'] = [IDP]
    m['trustedSigners'] = {IDP: [fp]}
    json.dump(m, open(MODEL, 'w'), indent=1)


def cfg(name):
    return {'protocol': 'WSFED', 'sessionId': 'w8-' + name, 'webapp': '', 'eventLog': 'events.jsonl',
            'keepAnomalous': True, 'defaultSource': 'User-Agent', 'listeners': {str(P_BROWSER): 'User-Agent'},
            'redact': ['wresult'],
            'endpoints': [
                {'actor': 'IdP', 'host': 'localhost:%d' % P_IDP, 'path': '/wsfed', 'methods': ['GET']},
                {'actor': 'SP', 'host': 'localhost:%d' % P_RP, 'path': '/fedizhelloworld/secure/fedservlet', 'methods': ['GET']},
                {'actor': 'SP', 'host': 'localhost:%d' % P_RP, 'path': '/fedizhelloworld/j_spring_fediz_security_check', 'methods': ['POST'], 'contentTypes': ['application/x-www-form-urlencoded']},
                {'actor': 'SP', 'host': 'localhost:%d' % P_RP, 'path': '/fedizhelloworld/secure/user/fedservlet', 'methods': ['GET']},
            ],
            'labels': [
                {'label': 'LoginInit', 'generic': 'Request', 'path': '/fedizhelloworld/secure/fedservlet'},
                {'label': 'WsfedRequest', 'generic': 'Request', 'path': '/wsfed', 'mandatoryParams': ['wtrealm', 'wreply']},
                {'label': 'WsfedResponse', 'generic': 'Response', 'path': '/wsfed', 'requiredParams': ['wresult']},
                {'label': 'WsfedACS', 'generic': 'Request', 'path': '/fedizhelloworld/j_spring_fediz_security_check', 'mandatoryParams': ['wresult']},
                {'label': 'AppAccess', 'generic': 'Request', 'path': '/fedizhelloworld/secure/user/fedservlet'},
            ],
            'metadata': ['wa', 'wtrealm', 'wctx', 'wreply', 'wresult', 'SAMLMessage', 'Issuer', 'Audience', 'SignedSubjectNameID', 'username']}


def wait(port, path, tries=120):
    for _ in range(tries):
        try:
            urllib.request.urlopen('http://127.0.0.1:%d%s' % (port, path), timeout=2); return True
        except urllib.error.HTTPError:
            return True
        except Exception:
            time.sleep(0.5)
    return False


def attacker_form():
    """Out of band (not through the victim's proxy): the attacker logs in as 'bob' and captures the IdP auto-POST
    form (wa / wresult for bob / the attacker's own wctx)."""
    import http.cookiejar
    cj = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj), type('NR', (urllib.request.HTTPRedirectHandler,), {'redirect_request': lambda *a, **k: None})())
    try:
        op.open(RP + '/secure/fedservlet', timeout=30)
    except urllib.error.HTTPError as e:
        loc = e.headers['Location']
    loc = loc.replace(IDP, IDP) + '&user=bob'
    form = urllib.request.urlopen(loc, timeout=30).read().decode()
    import uuid; p = os.path.join(F, 'attacker-form-%s.html' % uuid.uuid4().hex[:8]); open(p, 'w').write(form); return p


def one(scenario, n, attacker):
    name = '%s-%s-%d' % (REL, scenario, n); d = os.path.join(RUNS, name); os.makedirs(d, exist_ok=True)
    cfgp = os.path.join(d, 'config.json'); json.dump(cfg(name), open(cfgp, 'w'), indent=1)
    proxy = subprocess.Popen([JAVA, '-cp', JAR, 'eu.fbk.msclogger.StandaloneProxy', cfgp], cwd=d,
                             stdout=open(os.path.join(d, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)
    time.sleep(1.5)
    try:
        cmd = [VENV, os.path.join(F, 'driver.py'), '--proxy', 'http://127.0.0.1:%d' % P_BROWSER,
               '--rp', RP, '--idp', IDP, '--scenario', scenario]
        if scenario == 'attack': cmd += ['--attacker-form', attacker]
        o = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        open(os.path.join(d, 'browser.log'), 'w').write(o.stdout + o.stderr[-1500:])
    finally:
        proxy.terminate(); proxy.wait(timeout=20)
    time.sleep(0.8)
    out = os.path.join(d, 'checker-report.json')
    subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', MODEL,
                    os.path.join(d, 'events.jsonl'), '--json', out], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    rep = json.load(open(out)); rep = rep[0] if isinstance(rep, list) else rep
    rep['run'] = name; json.dump(rep, open(out, 'w'), indent=1)
    fails = sorted({c['id'] for c in rep.get('constraints', []) if c.get('status') == 'fail'})
    oc = [l for l in o.stdout.splitlines() if l.startswith('outcome:')]
    print('  %-22s fails=%s | %s' % (name, fails, (oc[-1] if oc else '')[:90]), flush=True)
    return fails


if __name__ == '__main__':
    assert wait(P_RP, '/fedizhelloworld/', 1) or True
    assert wait(P_IDP, '/idp-cert'), 'IdP down'
    build_model()
    res = {'conforming': [], 'attack': []}
    for n in range(1, 6):
        res['conforming'].append(one('conforming', n, None))
    for n in range(1, 6):
        atk = attacker_form()   # a fresh attacker token (fresh assertion ID) for each victim: no replay-cache hit
        res['attack'].append(one('attack', n, atk))
    json.dump(res, open(os.path.join(RUNS, 'summary-%s.json' % REL), 'w'), indent=1)
    print('done', REL, flush=True)
