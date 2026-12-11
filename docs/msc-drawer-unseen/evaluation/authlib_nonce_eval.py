"""Unseen CVE 8: Authlib 1.8.0 (GHSA-c5mf-xmp2-59rc: an ID Token with the claim nonce_supported=false disables the
nonce check) and 1.9.0 (fixed), Starlette Client (clients/authlib_starlette_client.py, unchanged, with its page /app
after the login, MSC_SHOW_USER). The IdP emits nonce_supported=false in the ID Token (a Keycloak hardcoded-claim
mapper on this Client), as some providers do. The check is skipped in parse_id_token, which the code flow also uses
(authorize_access_token), so the case is reproduced in the code flow. Scenarios: conforming; code-injection, as for
roadiz: the attacker's code (bound to the attacker's nonce) is delivered at the callback of the victim's login with
the victim's own state.
v1 prediction (PREDICTIONS.md, item 8): not detected, implicit/hybrid only (outside the models). Run under profile v2
(RESULTS-v2.md): requirement C9 (nonce model with AppAccess). Usage: MSC_PROFILE=v2 python3 evaluation/authlib_nonce_eval.py [--smoke] [--reuse]"""
import json, os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import runner as R
RELEASES = {'1.8.0': '.venv-authlib-180', '1.9.0': '.venv-authlib-190'}
SLUG, CID = 'authlib-nonce', 'msc-unseen-authlib-nonce'
# Client port and MSC Logger ports (User-Agent, Client back channel); env only for parallel lanes of other tools
# (msc-drawer-related-tools), the defaults are those of the screening runs
PORT = int(os.environ.get('MSC_NONCE_PORT', '5050'))
UA, BC = (int(x) for x in os.environ.get('MSC_NONCE_LOGGER', '8081,8082').split(','))
REDIRECTS = [f'http://localhost:{PORT}/cb']
LOGIN = f'http://localhost:{PORT}/login'

def mapper():
    """The IdP's ID Token carries nonce_supported=false (boolean)."""
    tok = R.setup_realm.admin()
    _, found = R.setup_realm.call('GET', f'/admin/realms/msc-study/clients?clientId={CID}', token=tok)
    base = f'/admin/realms/msc-study/clients/{found[0]["id"]}/protocol-mappers/models'
    _, ms = R.setup_realm.call('GET', base, token=tok)
    if not any(m['name'] == 'nonce_supported' for m in ms):
        R.setup_realm.call('POST', base, {'name': 'nonce_supported', 'protocol': 'openid-connect', 'protocolMapper': 'oidc-hardcoded-claim-mapper',
                                          'config': {'claim.name': 'nonce_supported', 'claim.value': 'false', 'jsonType.label': 'boolean',
                                                     'id.token.claim': 'true', 'access.token.claim': 'false', 'userinfo.token.claim': 'false'}}, tok)

def start(venv, d):
    env = dict(os.environ, HTTP_PROXY=f'http://127.0.0.1:{BC}', http_proxy=f'http://127.0.0.1:{BC}', NO_PROXY='', no_proxy='', MSC_SHOW_USER='1',
               OIDC_DISCOVERY=R.DISCOVERY, CLIENT_ID=CID, CLIENT_SECRET=R.setup_realm.ENV['RP_CLIENT_SECRET'], REDIRECT_URI=REDIRECTS[0])
    return subprocess.Popen([os.path.join(R.ROOT, venv, 'bin', 'python'), '-m', 'uvicorn', 'authlib_starlette_client:app', '--host', '127.0.0.1', '--port', str(PORT)],
                            cwd=os.path.join(R.ROOT, 'clients'), env=env, stdout=open(os.path.join(d, 'client.out'), 'w'), stderr=subprocess.STDOUT)

def run(name, venv, scenario):
    d = os.path.join(R.ROOT, R.RUNS, name); os.makedirs(d, exist_ok=True)
    for f in ('events.jsonl', 'idp-events.json', 'browser.log'):
        if os.path.exists(os.path.join(d, f)): os.remove(os.path.join(d, f))
    cfg = R.logger_config(name, PORT, '/login', ['/cb'])
    cfg['endpoints'].append({'actor': 'Client', 'host': f'localhost:{PORT}', 'path': '/app', 'methods': ['GET']})
    cfg['labels'] = [l for l in cfg['labels'] if l['label'] != 'AppAccess'] + [{'label': 'AppAccess', 'generic': 'Request', 'path': '/app'}]
    if (UA, BC) != (8081, 8082): cfg['listeners'] = {str(UA): 'User-Agent', str(BC): 'Client'}
    json.dump(cfg, open(os.path.join(d, 'config.json'), 'w'), indent=1)
    for p in (UA, BC, PORT): R.kill_port(p)
    time.sleep(1)
    proxy = subprocess.Popen([R.JAVA, '-cp', R.JAR, 'eu.fbk.msclogger.StandaloneProxy', f'{R.RUNS}/{name}/config.json'], cwd=R.ROOT,
                             stdout=open(os.path.join(d, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)
    time.sleep(1.5)
    c = start(venv, d); R.wait(PORT); time.sleep(1)
    R.setup_realm.events(CID)
    if scenario == 'conforming':
        out = R.flow('--start', LOGIN, '--callback-path', '/cb'); log = out.stdout + out.stderr[-1500:]
    else:
        att = R.flow('--start', LOGIN, '--callback-path', '/cb', '--capture-code', proxy=False)
        code = next((l.split(': ', 1)[1] for l in att.stdout.splitlines() if l.startswith('captured-code:')), '')
        log = 'attacker: ' + ('code captured' if code else 'CAPTURE FAILED ' + att.stdout[-300:] + att.stderr[-300:]) + '\n'
        R.setup_realm.events(CID)
        out = R.flow('--start', LOGIN, '--callback-path', '/cb', '--inject-code', code); log += out.stdout + out.stderr[-1500:]
    open(os.path.join(d, 'browser.log'), 'w').write(log)
    time.sleep(1)
    json.dump(R.setup_realm.events(CID), open(os.path.join(d, 'idp-events.json'), 'w'))
    c.terminate(); proxy.terminate()
    for p in (UA, BC, PORT): R.kill_port(p)

R.check_frozen(); R.ensure_client(CID, REDIRECTS); mapper()
reps = 1 if '--smoke' in sys.argv else R.REPS
for rel, venv in RELEASES.items():
    for sc in ('conforming', 'code-injection'):
        for k in range(1, reps + 1):
            n = f'{SLUG}-{rel}-{sc}-{k}'
            if '--reuse' in sys.argv and os.path.exists(os.path.join(R.ROOT, R.RUNS, n, 'idp-events.json')): continue
            run(n, venv, sc)
strict, relaxed = R.models(SLUG, REDIRECTS, base='reference-oidc-code-confidential-nonce-appaccess.json')
R.summarize(SLUG, list(RELEASES), ['conforming', 'code-injection'], strict, relaxed, 'C9')
