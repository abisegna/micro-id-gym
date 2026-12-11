"""PrOfESSOS (Mainka et al., EuroS&P 2017; github.com/RUB-NDS/PrOfESSOS at professos/UPSTREAM-COMMIT) on the OIDC CVEs
of the unseen test, on the affected and the fixed release. PrOfESSOS plays the OP: each Client is started with the
discovery URL of PrOfESSOS's Attacker OP for one test object (http://localhost:8702/<testId>), any client_id and secret
(the OP accepts any), and the usual MSC harness otherwise. The RP test configuration is set through PrOfESSOS's REST
API (/api/rp/<testId>/config) instead of its learning step, which logs in with two OPs and so needs a Client that asks
the user for the issuer; then each test step is run (/api/rp/<testId>/test/<step>). Step results, as PrOfESSOS reports
them: FAIL = the attack succeeded (the Client is vulnerable), PASS = it did not, UNDETERMINED = PrOfESSOS could not tell,
NOT_RUN. Deployment: professos/ (Dockerfile, professos.conf, apache-endpoints.conf, entrypoint.sh).
Usage: MSC_PROFILE=v2 python3 professos_eval.py [--reuse] [case ...] (the MSC Logger of the profile records the back channel)"""
import json, os, subprocess, sys, time, urllib.parse, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__)); UNSEEN = os.path.join(HERE, '..', 'msc-drawer-unseen')
sys.path.insert(0, os.path.join(UNSEEN, 'evaluation'))
import runner as R
API = os.environ.get('PROFESSOS_API', 'http://localhost:8790/api'); OUT = os.path.join(HERE, 'runs', 'professos'); os.makedirs(OUT, exist_ok=True)
os.environ['MSC_SHOW_USER'] = '1'
STEPS = os.environ.get('PROFESSOS_STEPS')   # comma-separated subset of the RP test plan; default: all steps
# per-step limit: some steps (e.g. Key Confusion on a Client that does not verify the ID token signature) keep
# PrOfESSOS's browser waiting; a step over the limit is recorded as ERROR timeout
STEP_TIMEOUT = int(os.environ.get('PROFESSOS_STEP_TIMEOUT', '150'))

def api(path, body=None, form=False, timeout=60):
    data = None if body is None else (urllib.parse.urlencode(body).encode() if form else json.dumps(body).encode())
    rq = urllib.request.Request(API + path, data=data, method='POST' if body is not None else 'GET',
                                headers={'Content-Type': 'application/x-www-form-urlencoded' if form else 'application/json', 'Accept': 'application/json'})
    with urllib.request.urlopen(rq, timeout=timeout) as r:
        t = r.read(); return json.loads(t) if t else None

CONTAINER = os.environ.get('PROFESSOS_CONTAINER', 'msc-professos')
# parallel lane (second container, professos/lane2): OP ports PROFESSOS_OP_PORTS ('8711 8712'), Logger ports RT_LOGGER,
# Client port RT_PORT (the known-CVE cases only)
HONEST_PORT, EVIL_PORT = os.environ.get('PROFESSOS_OP_PORTS', '8701 8702').split()
LOG_UA, LOG_BC = (int(x) for x in os.environ.get('RT_LOGGER', '8081,8082').split(','))

def ready(limit=300):
    # WildFly needs about 80 s to deploy PrOfESSOS after a (re)start; the API answers only then
    t0 = time.time()
    while time.time() - t0 < limit:
        try: api('/rp/create-test-object', {}, form=True, timeout=10); return True
        except Exception: time.sleep(5)
    return False

KEYCLOAK = 'msc-drawer-conformance-keycloak-keycloak-1'

def wait_docker(limit=900):
    """If Docker Desktop is gone (it was quit twice from outside the runs), poll 'docker version' every 30 s for up to
    15 min; when it is back, start Keycloak again and wait for the realm. Returns False if Docker did not come back."""
    t0 = time.time(); said = False
    while subprocess.run(['docker', 'version', '--format', '{{.Server.Version}}'], capture_output=True, timeout=60).returncode != 0:
        if not said: print('  [harness] Docker is not running: waiting (up to 15 min)', flush=True); said = True
        if time.time() - t0 > limit: return False
        time.sleep(30)
    if said:
        subprocess.run(['docker', 'start', KEYCLOAK], capture_output=True)
        for _ in range(60):
            try: urllib.request.urlopen('http://localhost:8080/realms/msc-study/.well-known/openid-configuration', timeout=5); break
            except Exception: time.sleep(5)
        print('  [harness] Docker is back; Keycloak started', flush=True)
    return True

def restart_container():
    if not wait_docker(): raise SystemExit('Docker did not come back within 15 min')
    print('  [harness] restarting the PrOfESSOS container', flush=True)
    subprocess.run(['docker', 'restart', '-t', '5', CONTAINER], capture_output=True)
    if not ready(): raise SystemExit('PrOfESSOS does not answer after a restart')

def unstick():
    """WildFly's JVM starts a new ChromeDriver per browser (two per step). The image is amd64, run under Rosetta on
    this arm64 host: now and then the JVM's child stays between fork and exec (state S, still named after the Java
    thread that spawned it, e.g. 'Exec Default Ex'), the JVM waits on it, and every later API call hangs. Kill such
    children (older than 15 s): the spawn then fails inside PrOfESSOS, the JVM goes on, and the step is run again."""
    out = subprocess.run(['docker', 'exec', CONTAINER, 'ps', '-eo', 'pid=,ppid=,etimes=,comm='], capture_output=True, text=True).stdout
    procs = [l.split(None, 3) for l in out.splitlines() if len(l.split(None, 3)) == 4]
    java = {p[0] for p in procs if p[3] == 'java'}
    stuck = [p for p in procs if p[1] in java and p[3] not in ('java', 'chromedriver', 'chromium-browse', 'chrome') and int(p[2]) > 15]
    for p in stuck:
        subprocess.run(['docker', 'exec', CONTAINER, 'kill', '-9', p[0]], capture_output=True)
        print(f'  [harness] killed stuck child {p[0]} ({p[3]}, {p[2]} s)', flush=True)
    return len(stuck)

class Wedged(Exception): pass

def run_step(tid, s):
    """One step, with a watchdog thread calling unstick() every 5 s; a step that errors is run again (at most 3
    tries); if the API does not answer any more after that, the container is wedged (Wedged)."""
    import threading
    stop = threading.Event(); killed = [0]
    def dog():
        while not stop.wait(5): killed[0] += unstick()
    th = threading.Thread(target=dog, daemon=True); th.start()
    try:
        for attempt in range(3):
            try: return api(f'/rp/{tid}/test/' + urllib.parse.quote(s), {}, timeout=STEP_TIMEOUT), attempt, killed[0]
            except Exception as e:
                err = f'ERROR {type(e).__name__}'; print(f'  [harness] {s}: {err} (try {attempt + 1})', flush=True)
                unstick()
                try: api('/rp/create-test-object', {}, form=True, timeout=60)
                except Exception: raise Wedged(s)
        return dict(Result=err), 3, killed[0]
    finally: stop.set()

def load(script):
    src = open(os.path.join(UNSEEN, 'evaluation', script)).read().split('R.check_frozen()')[0]
    g = {'__file__': os.path.join(UNSEEN, 'evaluation', script), '__name__': 'x'}; exec(compile(src, script, 'exec'), g); return g

GO = "window.location.href = '%s';"
# Clients with two providers: the script picks the provider whose OP PrOfESSOS asks for (§browser-input-op_url§)
PICK = "var op = '§browser-input-op_url§'; var id = op.indexOf(':8701/') >= 0 ? '%s' : '%s'; "
NEXTAUTH_GO = PICK % ('kc-a', 'kc-b') + "document.querySelector('form[action$=\"/signin/' + id + '\"]').submit();"
VIKUNJA_GO = PICK % ('Honest', 'Evil') + ("var n = 0; var t = setInterval(function () { var b = Array.from(document.querySelectorAll('button, a'))"
              ".find(function (e) { return e.textContent.indexOf(id) >= 0; }); if (b) { clearInterval(t); b.click(); } if (++n > 100) clearInterval(t); }, 200);")

def docker_start(name, args, env):
    subprocess.run(['docker', 'rm', '-f', name], capture_output=True)
    a = ['docker', 'run', '-d', '--name', name] + args[0]
    for k, v in env.items(): a += ['-e', f'{k}={v}']
    subprocess.run(a + args[1], capture_output=True)
    class C:
        def terminate(self): subprocess.run(['docker', 'rm', '-f', name], capture_output=True)
    return C()

NP = int(os.environ.get('MSC_NONCE_PORT', '5050'))
PROXY_ENV = {'HTTP_PROXY': 'http://host.docker.internal:8082', 'http_proxy': 'http://host.docker.internal:8082', 'NO_PROXY': '', 'no_proxy': '', 'NODE_USE_ENV_PROXY': '1'}

def nextauth_start(g, rel, d, honest, evil):
    # nextauth_eval.start, with the two providers on PrOfESSOS's Honest (kc-a) and Attacker (kc-b) OP
    env = dict(PROXY_ENV, CLIENT_SECRET='professos', NEXTAUTH_SECRET=os.urandom(16).hex(), NEXTAUTH_URL='http://localhost:5050',
               NEXT_TELEMETRY_DISABLED='1', KC_A_ISSUER=honest, KC_B_ISSUER=evil)
    return docker_start('msc-unseen-nextauth-run', (['-p', '5050:5050', '-v', os.path.join(UNSEEN, 'clients', 'nextauth', rel) + ':/app', '-w', '/app'],
                                                  ['node:24-bookworm', 'npx', 'next', 'start', '-p', '5050']), env)

def feathers_start(g, rel, d, honest, evil):
    # feathers_eval.starter, with the provider on PrOfESSOS's Attacker OP
    env = dict(PROXY_ENV, CLIENT_ID='msc-unseen-feathers', CLIENT_SECRET='professos', JWT_SECRET=os.urandom(16).hex(), MSC_SHOW_USER='1',
               FEATHERS_AUTHORIZE_URL=evil + '/auth-req', FEATHERS_ACCESS_URL=evil + '/token-req', FEATHERS_PROFILE_URL=evil + '/user-info')
    c = docker_start('msc-unseen-feathers-run', (['-p', '5050:5050', '-v', os.path.join(UNSEEN, 'clients', 'feathers', rel) + ':/app', '-w', '/app'],
                                                 ['node:24-bookworm', 'node', 'app.js']), env)
    time.sleep(2); return c

def vikunja_start(g, rel, d, honest, evil):
    # vikunja_eval.start, with two providers on PrOfESSOS's Honest and Attacker OP (emailfallback on, as in the CVE
    # setup); the socat container also forwards the container's localhost:8701/8702 to the Logger's back-channel listener
    t = open(os.path.join(UNSEEN, 'clients', 'vikunja', 'config.yml.tmpl')).read().replace('__JWT__', os.urandom(16).hex())
    prov = t[t.index('      keycloak:'):]
    t = t[:t.index('      keycloak:')] + ''.join(prov.replace('keycloak:', key + ':').replace('"Keycloak"', '"' + label + '"')
                                                 .replace('http://localhost:8080/realms/msc-study', iss).replace('__SECRET__', 'professos')
                                                 for key, label, iss in (('honest', 'Honest', honest), ('evil', 'Evil', evil)))
    open(os.path.join(d, 'vikunja-config.yml'), 'w').write(t)
    for n in ('msc-unseen-vk-net', 'msc-unseen-vk-app'): subprocess.run(['docker', 'rm', '-f', n], capture_output=True)
    subprocess.run(['docker', 'run', '-d', '--name', 'msc-unseen-vk-net', '-p', '5090:3456', '--entrypoint', 'sh', 'alpine/socat', '-c',
                    'for p in 8080 8701 8702; do socat TCP-LISTEN:$p,fork,reuseaddr TCP:host.docker.internal:8082 & done; wait'], check=True, capture_output=True)
    subprocess.run(['docker', 'run', '-d', '--name', 'msc-unseen-vk-app', '--network', 'container:msc-unseen-vk-net', '--tmpfs', '/tmp:mode=1777',
                    '--tmpfs', '/db:mode=1777', '-v', os.path.join(d, 'vikunja-config.yml') + ':/app/vikunja/config.yml:ro', f'vikunja/vikunja:{rel}'],
                   check=True, capture_output=True)
    class C:
        def terminate(self):
            for n in ('msc-unseen-vk-app', 'msc-unseen-vk-net'): subprocess.run(['docker', 'rm', '-f', n], capture_output=True)
    return C()

CASES = {
    'authlib-cache': dict(script='authlib_cache_eval.py', releases=['1.6.10', '1.6.11'], target='http://localhost:5050/', go=GO % 'http://localhost:5050/login',
                          final='http://localhost:5050/app', starter=lambda g, rel, d: g['starter'](g['RELEASES'][rel])(d)),
    # port from MSC_NONCE_PORT (default 5050), Logger ports from MSC_NONCE_LOGGER: set both to this lane's (third instance)
    'authlib-nonce': dict(script='authlib_nonce_eval.py', releases=['1.8.0', '1.9.0'], target=f'http://localhost:{NP}/', go=GO % f'http://localhost:{NP}/login',
                          final=f'http://localhost:{NP}/app', port=NP, starter=lambda g, rel, d: g['start'](g['RELEASES'][rel], d)),
    'fastapi-users': dict(script='fastapi_users_eval.py', releases=['15.0.1', '15.0.2'], target='http://localhost:5050/', go=GO % 'http://localhost:5050/login',
                          final='http://localhost:5050/app', starter=lambda g, rel, d: g['starter'](g['RELEASES'][rel])(d)),
    'roadiz': dict(script='roadiz_eval.py', releases=['2.7.17', '2.7.18'], target='http://localhost:5050/', go=GO % 'http://localhost:5050/login',
                   final='http://localhost:5050/app', starter=lambda g, rel, d: g['start'](rel)),
    'nextauth': dict(script='nextauth_eval.py', releases=['4.24.14', '4.24.15'], target='http://localhost:5050/api/auth/signin', go=NEXTAUTH_GO,
                     final='http://localhost:5050/', profile='http://localhost:5050/api/auth/session', starter=nextauth_start, two_ops=True),
    'feathers': dict(script='feathers_eval.py', releases=['5.0.41', '5.0.42'], target='http://localhost:5050/', go=GO % 'http://localhost:5050/oauth/keycloak',
                     final='http://localhost:5050/done', starter=feathers_start, two_ops=True,
                     needles=('honest-op-test-subject', 'evil-op-test-subject')),   # the Feathers user entity holds the sub only
    'vikunja': dict(script='vikunja_eval.py', releases=['2.3.0', '2.4.0'], target='http://localhost:5090/login', go=VIKUNJA_GO, port=5090,
                    final='http://localhost:5090/', starter=vikunja_start, two_ops=True, needles=('Honest User', 'Evil User')),
}

# the four libraries of the known-CVE evaluation (known_cves_cases.py)
import known_cves_cases as K
for _n, _k in K.CASES.items():
    CASES[_n] = dict(script=None, releases=_k['releases'], target=K.BASE + '/', go=GO % _k['login'], final=_k['final'], port=K.PORT,
                     starter=(lambda k: lambda g, rel, d: k['start'](rel, d))(_k))
# Mattermost (row 5): static OpenID settings (endpoints of PrOfESSOS's evil OP, read from its discovery document when
# the Client starts); the account is shown by /api/v4/users/me (ProfileUrl), whose JSON carries the e-mail address
import mattermost_case as M
MMP = int(os.environ.get('MM_PORT', '5201'))
CASES['mattermost'] = dict(script=None, releases=M.RELEASES, target=f'http://localhost:{MMP}/login', go=GO % f'http://localhost:{MMP}/oauth/openid/login',
                           final=f'http://localhost:{MMP}/', profile=f'http://localhost:{MMP}/api/v4/users/me', port=MMP,
                           starter=lambda g, rel, d: M.start(rel, d, MMP, R.ISSUER, 'msc-related-mattermost', LOG_BC, secret='professos'))

def _safe_kill_port(port):
    # as runner.kill_port, but never a Docker Desktop process (it holds the published ports of containers)
    for pid in subprocess.run(['lsof', '-ti', f'tcp:{port}', '-sTCP:LISTEN'], capture_output=True, text=True).stdout.split():
        comm = subprocess.run(['ps', '-o', 'comm=', '-p', pid], capture_output=True, text=True).stdout.lower()
        if 'docker' not in comm and 'vpnkit' not in comm: subprocess.run(['kill', pid])
R.kill_port = _safe_kill_port
CASES['social-auth']['needles'] = tuple(os.environ.get('PROFESSOS_SA_NEEDLES', 'user=honest-user-name,user=evil-user-name').split(','))   # /me/ shows the Django username (PrOfESSOS's preferred_username: AbstractOPImplementation.getHonestUsername/getEvilUsername)

def one(name, c, rel):
    d = os.path.join(OUT, f'{name}-{rel}'); os.makedirs(d, exist_ok=True)
    if '--reuse' in sys.argv and os.path.exists(os.path.join(d, 'results.json')):
        return json.load(open(os.path.join(d, 'results.json')))['results']
    part = os.path.join(d, 'partial.json')   # steps already measured in an attempt that ended with a wedged container
    done = json.load(open(part)) if os.path.exists(part) else {}
    obj = api('/rp/create-test-object', {}, form=True); tid = obj['TestId']
    steps = [r['StepReference']['Name'] for r in obj['TestReport']['TestStepResult']]
    if STEPS: steps = [s for s in steps if s in STEPS.split(',')]
    issuer = f'http://localhost:{EVIL_PORT}/{tid}'
    api(f'/rp/{tid}/expose/' + urllib.parse.quote(steps[0]), {})   # creates the OP instances, so that discovery answers
    R.ISSUER, R.DISCOVERY = issuer, issuer + '/.well-known/openid-configuration'
    g = load(c['script']) if c['script'] else {}
    if g: g['R'].ISSUER, g['R'].DISCOVERY = R.ISSUER, R.DISCOVERY
    port = c.get('port', 5050)
    for p in (LOG_UA, LOG_BC, port): R.kill_port(p)
    time.sleep(1)
    cfg = R.logger_config('professos-' + name + '-' + rel, port, '/login', ['/callback'])
    cfg['eventLog'] = os.path.join('..', 'msc-drawer-related-tools', 'runs', 'professos', f'{name}-{rel}', 'backchannel.jsonl')
    cfg['listeners'] = {str(LOG_UA): 'User-Agent', str(LOG_BC): 'Client'}
    json.dump(cfg, open(os.path.join(d, 'logger-config.json'), 'w'), indent=1)
    lp = subprocess.Popen([R.JAVA, '-cp', R.JAR, 'eu.fbk.msclogger.StandaloneProxy', os.path.join(d, 'logger-config.json')], cwd=R.ROOT,
                          stdout=open(os.path.join(d, 'logger.out'), 'w'), stderr=subprocess.STDOUT)
    time.sleep(1.5)
    client = (c['starter'](g, rel, d, f'http://localhost:{HONEST_PORT}/{tid}', issuer) if c.get('two_ops') else c['starter'](g, rel, d))
    R.wait(port, tries=180); time.sleep(5)
    conf = dict(obj['TestConfig']); conf.update(UrlClientTarget=c['target'], SeleniumScript=c['go'], FinalValidUrl=c['final'],
                                               HonestUserNeedle=c.get('needles', ('user@honest.com',))[0], EvilUserNeedle=c.get('needles', (0, 'user@evil.com'))[1], ProfileUrl=c.get('profile', ''))
    api(f'/rp/{tid}/config', conf)
    res = {}; tries = {}
    try:
        for s in steps:
            if s in done and not done[s]['result'].startswith('ERROR'):
                res[s] = done[s]['result']; tries[s] = done[s]; continue
            t0 = time.time()
            r, attempt, killed = run_step(tid, s); res[s] = r['Result']
            tries[s] = dict(result=res[s], test_id=tid, retries=attempt, killed_children=killed)
            if len(r) > 1:
                json.dump(r, open(os.path.join(d, 'step-' + s.replace(' ', '_').replace('/', '_') + '.json'), 'w'), indent=1)
            json.dump(tries, open(part, 'w'), indent=1)
            print(f'  {name} {rel} {s}: {res[s]} ({time.time()-t0:.0f}s, retries {attempt}, killed {killed})', flush=True)
    finally:
        if hasattr(client, 'terminate'): client.terminate()
        lp.terminate()
        for p in (LOG_UA, LOG_BC, port): R.kill_port(p)
    json.dump(dict(test_id=tid, results=res, steps=tries), open(os.path.join(d, 'results.json'), 'w'), indent=1)
    return res

R.check_frozen()
if not ready(): raise SystemExit('PrOfESSOS API does not answer')
allres = {}
NAMES = [a for a in sys.argv[1:] if not a.startswith('--')]
for name in (NAMES or list(CASES)):
    for rel in [r for r in CASES[name]['releases'] if r in os.environ.get('PROFESSOS_RELEASES', r)]:
        attempt = 0
        while True:
            try: allres[f'{name}-{rel}'] = one(name, CASES[name], rel); break
            except (Wedged, TimeoutError, OSError) as e:
                docker_gone = subprocess.run(['docker', 'version'], capture_output=True, timeout=60).returncode != 0
                if not docker_gone:
                    attempt += 1
                    if attempt >= 4: raise SystemExit(f'{name} {rel}: PrOfESSOS wedged four times')
                print(f'  [harness] {name} {rel}: PrOfESSOS wedged ({type(e).__name__} {e}){" (Docker gone)" if docker_gone else ""}; restart and resume', flush=True)
                restart_container()
        json.dump(allres, open(os.path.join(OUT, 'professos-' + '-'.join(NAMES or ['all']) + ('-' + os.environ['PROFESSOS_RELEASES'] if os.environ.get('PROFESSOS_RELEASES') else '') + '.json'), 'w'), indent=1)
