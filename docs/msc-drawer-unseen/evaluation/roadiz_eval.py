"""Unseen CVE 3: roadiz/openid 2.7.17 (GHSA-3gx8-q682-38mx) and 2.7.18 (fixed), unchanged, in a minimal Client
(clients/roadiz/index.php). Scenarios: conforming; code-injection: the attacker logs in at the Client with their own
account outside the capture and keeps the code (bound to the attacker's nonce); the victim's browser starts a login
and the attacker's code is delivered at the callback with the victim's own state.
Prediction (PREDICTIONS.md, item 3): affected C8, C9; fixed C8; requirement C9. Model: nonce, with AppAccess (T6).
Usage: python3 evaluation/roadiz_eval.py [--smoke] [--reuse]"""
import json, os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import runner as R
RELEASES = ['2.7.17', '2.7.18']
SLUG, CID, PORT = 'roadiz', 'msc-unseen-roadiz', 5050
REDIRECTS = ['http://localhost:5050/callback']
LOGIN = 'http://localhost:5050/login'

class Container:
    def __init__(self, name): self.name = name
    def terminate(self): subprocess.run(['docker', 'rm', '-f', self.name], capture_output=True)

def start(rel):
    name = 'msc-unseen-roadiz-run'
    subprocess.run(['docker', 'rm', '-f', name], capture_output=True)
    env = {'ISSUER': R.ISSUER,
           'CLIENT_ID': CID, 'CLIENT_SECRET': R.setup_realm.ENV['RP_CLIENT_SECRET'], 'BACKCHANNEL_PROXY': 'http://host.docker.internal:8082'}
    a = ['docker', 'run', '-d', '--name', name, '-p', f'{PORT}:5050', '-v', os.path.join(R.ROOT, 'clients', 'roadiz', rel) + ':/app', '-w', '/app']
    for k, v in env.items(): a += ['-e', f'{k}={v}']
    subprocess.run(a + ['php:8.3-cli', 'php', '-S', '0.0.0.0:5050', 'index.php'], capture_output=True)
    return Container(name)

def run(name, rel, scenario):
    d = os.path.join(R.ROOT, R.RUNS, name); os.makedirs(d, exist_ok=True)
    for f in ('events.jsonl', 'idp-events.json', 'browser.log'):
        if os.path.exists(os.path.join(d, f)): os.remove(os.path.join(d, f))
    cfg = R.logger_config(name, PORT, '/login', ['/callback'])
    cfg['endpoints'].append({'actor': 'Client', 'host': f'localhost:{PORT}', 'path': '/app', 'methods': ['GET']})
    cfg['labels'] = [l for l in cfg['labels'] if l['label'] != 'AppAccess'] + [{'label': 'AppAccess', 'generic': 'Request', 'path': '/app'}]
    json.dump(cfg, open(os.path.join(d, 'config.json'), 'w'), indent=1)
    for p in (8081, 8082, PORT): R.kill_port(p)
    time.sleep(1)
    proxy = subprocess.Popen([R.JAVA, '-cp', R.JAR, 'eu.fbk.msclogger.StandaloneProxy', f'{R.RUNS}/{name}/config.json'], cwd=R.ROOT,
                             stdout=open(os.path.join(d, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)
    time.sleep(1.5)
    c = start(rel); R.wait(PORT); time.sleep(1)
    R.setup_realm.events(CID)
    if scenario == 'conforming':
        out = R.flow('--start', LOGIN, '--callback-path', '/callback'); log = out.stdout + out.stderr[-1500:]
    else:
        att = R.flow('--start', LOGIN, '--callback-path', '/callback', '--capture-code', proxy=False)
        code = next((l.split(': ', 1)[1] for l in att.stdout.splitlines() if l.startswith('captured-code:')), '')
        log = 'attacker: ' + ('code captured' if code else 'CAPTURE FAILED ' + att.stdout[-300:] + att.stderr[-300:]) + '\n'
        R.setup_realm.events(CID)
        out = R.flow('--start', LOGIN, '--callback-path', '/callback', '--inject-code', code); log += out.stdout + out.stderr[-1500:]
    open(os.path.join(d, 'browser.log'), 'w').write(log)
    time.sleep(1)
    json.dump(R.setup_realm.events(CID), open(os.path.join(d, 'idp-events.json'), 'w'))
    c.terminate(); proxy.terminate()
    for p in (8081, 8082, PORT): R.kill_port(p)

R.check_frozen(); R.ensure_client(CID, REDIRECTS)
reps = 1 if '--smoke' in sys.argv else R.REPS
for rel in RELEASES:
    for sc in ('conforming', 'code-injection'):
        for k in range(1, reps + 1):
            n = f'{SLUG}-{rel}-{sc}-{k}'
            if '--reuse' in sys.argv and os.path.exists(os.path.join(R.ROOT, R.RUNS, n, 'idp-events.json')): continue
            run(n, rel, sc)
strict, relaxed = R.models(SLUG, REDIRECTS, base='reference-oidc-code-confidential-nonce-appaccess.json')
R.summarize(SLUG, RELEASES, ['conforming', 'code-injection'], strict, relaxed, 'C9')
