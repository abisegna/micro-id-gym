"""MoScan (Wei et al., ISSTA 2021; github.com/baigd/moscan at UPSTREAM-COMMIT) on the OIDC CVEs of the unseen test, on
the affected and the fixed release. MoScan is used as its README describes: two mitmproxy instances with main.py, one
per browser; the attacker's browser sends the header 'longming' (ModHeader, here modheader.py); the attacker logs in
first: MoScan stores the target parameter of the IdP's redirect and kills the flow; then the victim logs in: MoScan puts
the stored value into the victim's redirect, and looks in the responses for the account names. Changes to MoScan for
Keycloak: moscan/MOSCAN-KEYCLOAK.diff. Targets: 'code=' (MoScan's Facebook branch) and 'state=' (its Twitter branch).
Verdict lines of MoScan: '[CSRF] Succeed' (the victim's browser shows the attacker's account), '[CSRF] Succeed, but
login with origin user', none (no response names an account). The Client's back-channel goes through the MSC Logger
proxy only because the deployments are configured that way; its capture is not used here.
Usage: MSC_PROFILE=v2 python3 moscan_eval.py [case ...]"""
import glob, json, os, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__)); UNSEEN = os.path.join(HERE, '..', 'msc-drawer-unseen')
sys.path.insert(0, os.path.join(UNSEEN, 'evaluation'))
import runner as R
MITM = os.path.join(HERE, '..', '..', '..', 'related-tools', '.venv-moscan', 'bin', 'mitmdump')
MOSCAN = os.path.join(HERE, 'moscan'); OUT = os.path.join(HERE, 'runs'); os.makedirs(OUT, exist_ok=True)
VICTIM, ATTACKER, PW = R.setup_realm.ENV['TEST_USER'], 'moscan-attacker', R.setup_realm.ENV['TEST_USER_PASSWORD']
os.environ['MSC_SHOW_USER'] = '1'

def load(script):
    """The functions of an eval script (everything before its main part)."""
    src = open(os.path.join(UNSEEN, 'evaluation', script)).read().split('R.check_frozen()')[0]
    g = {'__file__': os.path.join(UNSEEN, 'evaluation', script), '__name__': 'x'}; exec(compile(src, script, 'exec'), g); return g

def term(x):
    if x is None: return
    if hasattr(x, 'terminate'): x.terminate()

CASES = {}
def case(name, script, releases, cid, redirects, start_url, cb, starter, **kw): CASES[name] = dict(script=script, releases=releases, cid=cid, redirects=redirects, start=start_url, cb=cb, starter=starter, **kw)
case('fastapi-users', 'fastapi_users_eval.py', ['15.0.1', '15.0.2'], 'msc-unseen-fastapi-users', ['http://localhost:5050/callback'], 'http://localhost:5050/login', '/callback',
     lambda g, rel, d: g['starter'](g['RELEASES'][rel])(d), after='fastapi-users')
case('authlib-cache', 'authlib_cache_eval.py', ['1.6.10', '1.6.11'], 'msc-unseen-authlib-cache', ['http://localhost:5050/cb'], 'http://localhost:5050/login', '/cb',
     lambda g, rel, d: g['starter'](g['RELEASES'][rel])(d))
case('roadiz', 'roadiz_eval.py', ['2.7.17', '2.7.18'], 'msc-unseen-roadiz', ['http://localhost:5050/callback'], 'http://localhost:5050/login', '/callback',
     lambda g, rel, d: g['start'](rel))
case('authlib-nonce', 'authlib_nonce_eval.py', ['1.8.0', '1.9.0'], 'msc-unseen-authlib-nonce', ['http://localhost:5050/cb'], 'http://localhost:5050/login', '/cb',
     lambda g, rel, d: g['start'](g['RELEASES'][rel], d))
case('airflow-keycloak', 'airflow_eval.py', ['0.6.0', '0.7.0'], 'msc-unseen-airflow', ['http://localhost:5050/auth/login_callback'], 'http://localhost:5050/auth/login', '/auth/login_callback',
     lambda g, rel, d: g['starter'](g['RELEASES'][rel])(d))
case('feathers', 'feathers_eval.py', ['5.0.41', '5.0.42'], 'msc-unseen-feathers', None, 'http://localhost:5050/oauth/keycloak', None,
     lambda g, rel, d: g['starter'](rel)(d), after='feathers')
case('nextauth', 'nextauth_eval.py', ['4.24.14', '4.24.15'], None, None, 'http://localhost:5050/', '/api/auth/callback/kc-a',
     lambda g, rel, d: g['start'](rel, d), mode='nextauth')
case('vikunja', 'vikunja_eval.py', ['2.3.0', '2.4.0'], 'msc-unseen-vikunja', ['http://localhost:5090/auth/openid/keycloak'], None, '/auth/openid/keycloak',
     lambda g, rel, d: g['start'](rel, d), port=5090)

# the four libraries of the known-CVE evaluation (known_cves_cases.py); their Keycloak clients exist (known-CVE harness)
import known_cves_cases as K
for _n, _k in K.CASES.items():
    case(_n, None, _k['releases'], _k['cid'], [_k['redirect']], _k['login'], _k['cb'], (lambda k: lambda g, rel, d: k['start'](rel, d))(_k), port=K.PORT)
UA, BC = K.UA_PORT, K.BC_PORT     # the Logger's listeners (RT_LOGGER, default 8081,8082), for parallel lanes

# Mattermost (row 5): own Keycloak Client msc-related-mattermost (the screening's msc-unseen-mattermost asserts the
# e-mail from lastName for the CVE's attack accounts; MoScan logs in with its two ordinary accounts)
import mattermost_case as M
MM_PORT = int(os.environ.get('MM_PORT', '5200'))
case('mattermost', None, M.RELEASES, 'msc-related-mattermost', [f'http://localhost:{MM_PORT}/signup/openid/complete'],
     f'http://localhost:{MM_PORT}/oauth/openid/login', '/signup/openid/complete',
     lambda g, rel, d: M.start(rel, d, MM_PORT, R.ISSUER, 'msc-related-mattermost', BC), port=MM_PORT, after='mattermost')

def _safe_kill_port(port):
    # as runner.kill_port, but never a Docker Desktop process (it holds the published ports of containers)
    for pid in subprocess.run(['lsof', '-ti', f'tcp:{port}', '-sTCP:LISTEN'], capture_output=True, text=True).stdout.split():
        comm = subprocess.run(['ps', '-o', 'comm=', '-p', pid], capture_output=True, text=True).stdout.lower()
        if 'docker' not in comm and 'vpnkit' not in comm: subprocess.run(['kill', pid])
R.kill_port = _safe_kill_port

def emails():
    tok = R.setup_realm.admin()
    return {u: R.setup_realm.call('GET', f'/admin/realms/msc-study/users?username={u}&exact=true', token=tok)[1][0].get('email', '') for u in (VICTIM, ATTACKER)}

def browser(c, user, port):
    if c['script'] == 'vikunja_eval.py':
        cmd = [R.DRIVER_PY, os.path.join(UNSEEN, 'clients', 'vikunja', 'browser.py'), '--proxy', f'http://127.0.0.1:{port}', 'login', user, PW]
    else:
        cmd = [R.DRIVER_PY, os.path.join(HERE, 'browser.py'), '--proxy', f'http://127.0.0.1:{port}', '--start', c['start'], '--user', user, '--password', PW,
               '--mode', c.get('mode', 'plain'), '--after', c.get('after', 'none')]
    o = subprocess.run(cmd, capture_output=True, text=True, timeout=180); return o.stdout + o.stderr[-600:]

def one(name, c, g, rel, target):
    port = c.get('port', 5050); rid = f'{name}-{rel}-{target.rstrip("=")}'
    d = os.path.join(OUT, rid); os.makedirs(d, exist_ok=True)
    for f in glob.glob(os.path.join(MOSCAN, 'RAM', '*')): os.remove(f)
    for p in (UA, BC, 8091, 8092, port): R.kill_port(p)
    time.sleep(1)
    cfg = R.logger_config('related-' + rid, port, '/login', ['/callback']); cfg['eventLog'] = os.path.join('..', 'msc-drawer-related-tools', 'runs', rid, 'backchannel.jsonl')
    cfg['listeners'] = {str(UA): 'User-Agent', str(BC): 'Client'}
    json.dump(cfg, open(os.path.join(d, 'logger-config.json'), 'w'), indent=1)
    lp = subprocess.Popen([R.JAVA, '-cp', R.JAR, 'eu.fbk.msclogger.StandaloneProxy', os.path.join(d, 'logger-config.json')], cwd=R.ROOT,
                          stdout=open(os.path.join(d, 'logger.out'), 'w'), stderr=subprocess.STDOUT)
    time.sleep(1.5)
    client = c['starter'](g, rel, d); R.wait(port, tries=120); time.sleep(3)
    # better-auth's page names the account by its e-mail address: the names MoScan looks for include it
    em = emails() if name in ('better-auth', 'mattermost') else {}
    env = dict(os.environ, MOSCAN_RP=f'localhost:{port}', MOSCAN_IDP='localhost:8080', MOSCAN_TARGET=target,
               MOSCAN_VICTIM=','.join(x for x in (VICTIM, em.get(VICTIM)) if x), MOSCAN_ATTACKER=','.join(x for x in (ATTACKER, em.get(ATTACKER)) if x))
    mv = subprocess.Popen([MITM, '-q', '-s', 'main.py', '--listen-port', '8091'], cwd=MOSCAN, env=env, stdout=open(os.path.join(d, 'mitm-victim.out'), 'w'), stderr=subprocess.STDOUT)
    ma = subprocess.Popen([MITM, '-q', '-s', 'modheader.py', '-s', 'main.py', '--listen-port', '8092'], cwd=MOSCAN, env=env, stdout=open(os.path.join(d, 'mitm-attacker.out'), 'w'), stderr=subprocess.STDOUT)
    time.sleep(4)
    log = 'attacker browser:\n' + browser(c, ATTACKER, 8092)
    time.sleep(1)
    log += '\nvictim browser:\n' + browser(c, VICTIM, 8091)
    time.sleep(7)
    open(os.path.join(d, 'browsers.log'), 'w').write(log)
    for m, who in ((mv, 'victim'), (ma, 'attacker')):
        lf = [f for f in glob.glob(os.path.join(MOSCAN, 'log', '*')) if f.endswith(' ' + str(m.pid))]
        open(os.path.join(d, f'moscan-{who}.log'), 'w').write(open(lf[0]).read() if lf else '(no MoScan log)')
        m.terminate()
    if c['script'] == 'vikunja_eval.py': g['stop']()
    else: term(client)
    lp.terminate()
    for p in (UA, BC, 8091, 8092, port): R.kill_port(p)
    v = open(os.path.join(d, 'moscan-victim.log')).read()
    verdict = ('[CSRF] Succeed, but login with origin user' if '[CSRF] Succeed, but login with origin user' in v else '[CSRF] Succeed' if '[CSRF] Succeed' in v else 'no CSRF verdict')
    sta = 'STA NO' if '[STA] NO!' in v else 'STA OK' if '[STA] OK!' in v else ''
    subst = 'substituted' if 'If succeed? True' in v else 'not substituted'
    return dict(run=rid, case=name, release=rel, target=target, verdict=verdict, state_check=sta, substitution=subst)

R.check_frozen()
rows = []
for name in (sys.argv[1:] or list(CASES)):
    c = CASES[name]; g = load(c['script']) if c['script'] else {}
    if name == 'mattermost': R.ensure_client(c['cid'], c['redirects'])
    elif not c['script']:   # the known-CVE Keycloak clients exist; a lane on another port adds its redirect URI
        tok = R.setup_realm.admin(); cl = R.setup_realm.call('GET', f"/admin/realms/msc-study/clients?clientId={c['cid']}", token=tok)[1][0]
        if c['redirects'][0] not in cl['redirectUris']:
            cl['redirectUris'].append(c['redirects'][0]); R.setup_realm.call('PUT', f"/admin/realms/msc-study/clients/{cl['id']}", cl, tok)
    elif name == 'feathers': g['R'].ensure_client(c['cid'], ['http://localhost:5050/oauth/keycloak/callback'])
    elif name == 'nextauth':
        for p, cid in g['CIDS'].items(): R.ensure_client(cid, [g['REDIRECTS'][p]])
    else: R.ensure_client(c['cid'], c['redirects'])
    if name == 'authlib-nonce': g['mapper']()     # the IdP's ID Token carries nonce_supported=false (as in the MSC run)
    for rel in c['releases']:
        for target in ('code=', 'state='):
            r = one(name, c, g, rel, target); rows.append(r); print(json.dumps(r))
            json.dump(rows, open(os.path.join(OUT, 'moscan-' + '-'.join(sys.argv[1:] or ['all']) + '.json'), 'w'), indent=1)
