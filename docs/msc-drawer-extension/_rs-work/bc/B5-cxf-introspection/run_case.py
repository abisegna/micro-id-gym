"""B5, GHSA-542g-m3fx-q86f (CVE-2026-50623): Apache CXF TokenIntrospectionService answers without authorization.
cxf-rt-rs-security-oauth2 4.2.1 / 4.2.2 (Maven Central), Java 17, app/AsMain.java.
Conforming: the protected resource introspects a token with its HTTP Basic client credentials.
Attack (the advisory's): the same introspection request without credentials.
Usage: python3 run_case.py <scratch dir>   (<scratch>/cxf/<release>/lib and <scratch>/cxf/classes-<release>)"""
import json, os, secrets, subprocess, sys, time, base64
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from common import *
S = sys.argv[1]
CASE = os.path.dirname(os.path.abspath(__file__))
AS, PROXY = 12312, 12323
J17 = '/Library/Java/JavaVirtualMachines/temurin-17.jdk/Contents/Home/bin/java'
MODEL = os.path.join(CFG, 'reference-oauth-introspection.json')
CONFIG = {'protocol': 'OAuth', 'sessionId': 'bc-cxf-introspection', 'webapp': '', 'eventLog': 'events.jsonl', 'keepAnomalous': True,
          'defaultSource': 'Client', 'listeners': {str(PROXY): 'Client'},
          'endpoints': [{'actor': 'AS', 'host': 'localhost:%d' % AS, 'path': '/introspect'}],
          'labels': [{'label': 'IntrospectionRequest', 'generic': 'Request', 'path': '/introspect', 'mandatoryParams': ['token']},
                     {'label': 'IntrospectionResponse', 'generic': 'Response', 'path': '/introspect', 'requiredParams': ['active']}],
          'metadata': ['Authorization', 'token', 'active', 'client_id', 'error', 'WWW-Authenticate'],
          'redact': ['token', 'access_token', 'client_secret', 'password']}
for rel in ('4.2.1', '4.2.2'):
    rs_secret, tok = secrets.token_urlsafe(16), secrets.token_urlsafe(24)
    env = dict(os.environ, AS_PORT=str(AS), RS_ID='rs1', RS_SECRET=rs_secret, ACCESS_TOKEN=tok)
    srv = subprocess.Popen([J17, '-cp', '%s/cxf/classes-%s:%s/cxf/%s/lib/*' % (S, rel, S, rel), 'demo.AsMain'], env=env,
                           stdout=open('%s/cxf/as-%s.log' % (S, rel), 'w'), stderr=subprocess.STDOUT)
    assert wait_port(AS, 60)
    time.sleep(1)
    try:
        for sc in ('conforming', 'attack'):
            for n in range(1, 6):
                run = os.path.join(CASE, 'runs', '%s-%s-%d' % (rel, sc, n))
                p = proxy_start(run, CONFIG, PROXY)
                h = {'Content-Type': 'application/x-www-form-urlencoded'}
                if sc == 'conforming':
                    h['Authorization'] = 'Basic ' + base64.b64encode(('rs1:' + rs_secret).encode()).decode()
                st, body, _ = http('POST', 'http://localhost:%d/introspect' % AS, form({'token': tok}), h, proxy=PROXY)
                proxy_stop(p)
                bj = json.loads(body) if body.startswith('{') else {}
                open(os.path.join(run, 'driver.log'), 'w').write(json.dumps({'release': rel, 'scenario': sc, 'status': st, 'active': bj.get('active')}) + '\n')
                rep = check(MODEL, run)
                print(rel, sc, n, 'HTTP', st, 'active=%s' % bj.get('active'), codes(rep), flush=True)
    finally:
        srv.terminate(); srv.wait(10)
print(*tabulate(CASE, ['4.2.1', '4.2.2'], 'N2')[1], sep='\n')
