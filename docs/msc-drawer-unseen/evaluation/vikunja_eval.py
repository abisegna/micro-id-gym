"""Unseen CVE 9: Vikunja 2.3.0 (GHSA-xv7q-fvmc-jx96) and 2.4.0 (fixed), unchanged images, OIDC provider Keycloak with
emailfallback on (clients/vikunja/config.yml.tmpl). Vikunja's HTTP client (Go) does not use a proxy for 'localhost':
a socat container, which holds the network namespace, forwards the container's localhost:8080 to the Logger's
back-channel listener (8082), which reads the Host header. The browser emulates the frontend (clients/vikunja/browser.py).
Scenarios: conforming (test user, new account); email-fallback: a local account 'victim' with email victim@vikunja.test
is registered (outside the capture); the attacker logs in at Keycloak as vk-attacker, whose email claim is
victim@vikunja.test, not verified (clients/vikunja/setup_attacker.py).
Prediction (PREDICTIONS.md, item 9): strict C24, C25 on the affected release; fixed C24, and C25 if it still logs the
user in; requirement C25; relaxed: not detected. Model: nonce with AppAccess (T6 = GET /api/v1/user).
Usage: python3 evaluation/vikunja_eval.py [--smoke] [--reuse]"""
import json, os, secrets, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'clients', 'vikunja'))
import runner as R
import setup_attacker
RELEASES = ['2.3.0', '2.4.0']
SLUG, CID, PORT = 'vikunja', 'msc-unseen-vikunja', 5090
REDIRECTS = ['http://localhost:5090/auth/openid/keycloak']
BROWSER = os.path.join(R.ROOT, 'clients', 'vikunja', 'browser.py')

def start(rel, d):
    t = open(os.path.join(R.ROOT, 'clients', 'vikunja', 'config.yml.tmpl')).read()
    t = t.replace('__JWT__', secrets.token_hex(16)).replace('__SECRET__', R.setup_realm.ENV['RP_CLIENT_SECRET'])
    open(os.path.join(d, 'vikunja-config.yml'), 'w').write(t)
    for n in ('msc-unseen-vk-net', 'msc-unseen-vk-app'): subprocess.run(['docker', 'rm', '-f', n], capture_output=True)
    subprocess.run(['docker', 'run', '-d', '--name', 'msc-unseen-vk-net', '-p', f'{PORT}:3456', 'alpine/socat',
                    'TCP-LISTEN:8080,fork,reuseaddr', 'TCP:host.docker.internal:8082'], check=True, capture_output=True)
    subprocess.run(['docker', 'run', '-d', '--name', 'msc-unseen-vk-app', '--network', 'container:msc-unseen-vk-net', '--tmpfs', '/tmp:mode=1777',
                    '--tmpfs', '/db:mode=1777', '-v', os.path.join(d, 'vikunja-config.yml') + ':/app/vikunja/config.yml:ro', f'vikunja/vikunja:{rel}'],
                   check=True, capture_output=True)
    for _ in range(60):
        try:
            if json.load(R.urllib.request.urlopen(f'http://localhost:{PORT}/api/v1/info', timeout=3)).get('version'): break
        except Exception: pass
        time.sleep(1)

def stop():
    for n in ('msc-unseen-vk-app', 'msc-unseen-vk-net'): subprocess.run(['docker', 'rm', '-f', n], capture_output=True)

def browser(*a, proxy=True):
    return subprocess.run([R.DRIVER_PY, BROWSER] + (['--proxy', 'http://127.0.0.1:8081'] if proxy else []) + list(a), capture_output=True, text=True, timeout=180)

def run(name, rel, scenario):
    d = os.path.join(R.ROOT, R.RUNS, name); os.makedirs(d, exist_ok=True)
    for f in ('events.jsonl', 'idp-events.json', 'browser.log'):
        if os.path.exists(os.path.join(d, f)): os.remove(os.path.join(d, f))
    cfg = R.logger_config(name, PORT, '/api/v1/info', ['/auth/openid/keycloak'])
    cfg['endpoints'] += [{'actor': 'Client', 'host': f'localhost:{PORT}', 'path': p, 'methods': m} for p, m in
                         (('/api/v1/auth/openid/keycloak/callback', ['POST']), ('/api/v1/user', ['GET']))]
    cfg['labels'] = [l for l in cfg['labels'] if l['label'] != 'AppAccess'] + [{'label': 'AppAccess', 'generic': 'Request', 'path': '/api/v1/user'}]
    json.dump(cfg, open(os.path.join(d, 'config.json'), 'w'), indent=1)
    for p in (8081, 8082, PORT): R.kill_port(p)
    time.sleep(1)
    proxy = subprocess.Popen([R.JAVA, '-cp', R.JAR, 'eu.fbk.msclogger.StandaloneProxy', f'{R.RUNS}/{name}/config.json'], cwd=R.ROOT,
                             stdout=open(os.path.join(d, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)
    time.sleep(1.5)
    start(rel, d); R.setup_realm.events(CID)
    if scenario == 'conforming':
        out = browser('login', R.setup_realm.ENV['TEST_USER'], R.setup_realm.ENV['TEST_USER_PASSWORD']); log = out.stdout + out.stderr[-1000:]
    else:
        reg = browser('register', 'victim', setup_attacker.VICTIM_EMAIL, 'VictimLocal-' + secrets.token_hex(6), proxy=False)
        out = browser('login', setup_attacker.USER, R.setup_realm.ENV['TEST_USER_PASSWORD']); log = reg.stdout + out.stdout + out.stderr[-1000:]
    open(os.path.join(d, 'browser.log'), 'w').write(log)
    time.sleep(1)
    json.dump(R.setup_realm.events(CID), open(os.path.join(d, 'idp-events.json'), 'w'))
    stop(); proxy.terminate()
    for p in (8081, 8082, PORT): R.kill_port(p)

R.check_frozen(); R.ensure_client(CID, REDIRECTS); setup_attacker.setup()
reps = 1 if '--smoke' in sys.argv else R.REPS
for rel in RELEASES:
    for sc in ('conforming', 'email-fallback'):
        for k in range(1, reps + 1):
            n = f'{SLUG}-{rel}-{sc}-{k}'
            if '--reuse' in sys.argv and os.path.exists(os.path.join(R.ROOT, R.RUNS, n, 'idp-events.json')): continue
            run(n, rel, sc)
strict, relaxed = R.models(SLUG, REDIRECTS, base='reference-oidc-code-confidential-nonce-appaccess.json')
R.summarize(SLUG, RELEASES, ['conforming', 'email-fallback'], strict, relaxed, 'C25')
