"""Shared harness of the unseen-CVE test (PROTOCOL.md of ../msc-drawer-full-coverage, Amendment 5, PREDICTIONS.md).
Each Client runs unchanged on its affected and fixed release as a confidential Client of the local Keycloak 26.4.0,
behind the MSC Logger proxy (8081 browser, 8082 Client back-channel). The frozen jar and models are checked against
FROZEN.json before any run. Outcomes come from the Keycloak event log and the browser, not from the Logger."""
import base64, hashlib, json, os, re, subprocess, sys, time, urllib.parse, urllib.request, urllib.error

HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE); DOCS = os.path.dirname(ROOT)
sys.path.insert(0, os.path.join(DOCS, 'msc-drawer-conformance-apps'))
import setup_realm  # noqa: E402
TOOL = os.path.join(DOCS, '..', 'frontend', 'msc-logger-2'); JAR = os.path.join(TOOL, 'msc-logger-2.jar')
JAVA = os.path.join(subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
DRIVER_PY = os.path.join(DOCS, 'msc-drawer-conformance-clients', '.venv', 'bin', 'python')
APP_FLOW = os.path.join(DOCS, 'msc-drawer-conformance-apps', 'app_flow.py')
ISSUER = 'http://localhost:8080/realms/msc-study'; DISCOVERY = ISSUER + '/.well-known/openid-configuration'
# MSC_PROFILE=v2: the profile revised after the evaluation of the frozen profile v1 (FROZEN-v2.json); its runs and
# deployment models are kept apart from those of v1 (runs-v2/, models-v2/)
PROFILE = os.environ.get('MSC_PROFILE', 'v1')
_FROZEN = os.path.join(DOCS, 'msc-drawer-full-coverage', 'FROZEN.json' if PROFILE == 'v1' else f'FROZEN-{PROFILE}.json')
FROZEN = json.load(open(_FROZEN)) if os.path.exists(_FROZEN) or not os.environ.get('MSC_DEV') else {}
RUNS, MODELS = ('runs', 'models') if PROFILE == 'v1' else (f'runs-{PROFILE}', f'models-{PROFILE}')
V2_REQUIREMENT = {'fastapi-users': 'C26', 'vikunja': 'C27'}
for _d in (RUNS, MODELS): os.makedirs(os.path.join(ROOT, _d), exist_ok=True)
REPS = 5

def sha(p): return hashlib.sha256(open(p, 'rb').read()).hexdigest()

def check_frozen():
    if os.environ.get('MSC_DEV'): print('MSC_DEV: frozen hashes not checked (development run, not an evaluation run)'); return
    assert sha(JAR) == FROZEN['jar'], 'jar differs from FROZEN.json'
    for m, h in FROZEN['models'].items(): assert sha(os.path.join(TOOL, m)) == h, m + ' differs from FROZEN.json'

def kill_port(port):
    for p in subprocess.run(['lsof', '-ti', f'tcp:{port}', '-sTCP:LISTEN'], capture_output=True, text=True).stdout.split():
        subprocess.run(['kill', p])

def wait(port, tries=60):
    for _ in range(tries):
        try: urllib.request.urlopen(f'http://127.0.0.1:{port}/', timeout=2); return True
        except urllib.error.HTTPError: return True
        except Exception: time.sleep(0.5)
    return False

def ensure_client(cid, redirect_uris):
    """A confidential Client of the realm with the given registered redirect URIs (deployment configuration)."""
    tok = setup_realm.admin()
    base = redirect_uris[0].split('/', 3)[0] + '//' + redirect_uris[0].split('/')[2]
    c = {'clientId': cid, 'name': cid, 'enabled': True, 'protocol': 'openid-connect', 'standardFlowEnabled': True,
         'implicitFlowEnabled': False, 'directAccessGrantsEnabled': False, 'serviceAccountsEnabled': False, 'publicClient': False,
         'secret': setup_realm.ENV['RP_CLIENT_SECRET'], 'redirectUris': redirect_uris, 'webOrigins': [base], 'rootUrl': base}
    st, _ = setup_realm.call('POST', '/admin/realms/msc-study/clients', c, tok)
    assert st in (201, 409), st

def logger_config(name, port, login_path, callback_paths, callback_methods=('GET',), extra_metadata=()):
    cfg = json.load(open(os.path.join(DOCS, 'msc-drawer-known-cves', 'config', 'oidc-keycloak.json')))
    cfg['webapp'] = ''; cfg['eventLog'] = f'{RUNS}/{name}/events.jsonl'; cfg['sessionId'] = 'unseen-' + name
    cfg['endpoints'] = [e for e in cfg['endpoints'] if e['actor'] != 'Client']
    # Phase 1 does not require HTTP Basic: client_secret_post is also standard (RFC 6749, 2.3.1); the strict model
    # still requires the Authorization header of T4, the relaxed one does not
    for e in cfg['endpoints']: e.pop('requiredHeaders', None)
    cfg['endpoints'].append({'actor': 'Client', 'host': f'localhost:{port}', 'path': login_path, 'methods': ['GET']})
    for cp in callback_paths:
        cfg['endpoints'].append({'actor': 'Client', 'host': f'localhost:{port}', 'path': cp, 'methods': list(callback_methods)})
    cfg['labels'] = [l for l in cfg['labels'] if l['label'] not in ('Callback', 'LoginInit', 'AuthRedirect')]
    for cp in callback_paths:
        cfg['labels'].append({'label': 'Callback', 'generic': 'Request', 'path': cp, 'mandatoryParams': ['code']})
    cfg['labels'] += [{'label': 'LoginInit', 'generic': 'Request', 'path': login_path},
                      {'label': 'AuthRedirect', 'generic': 'Response', 'path': login_path, 'requiredParams': ['response_type', 'client_id', 'redirect_uri']}]
    # v2: 'username', the account named in a response of the Client (C27)
    cfg['metadata'] += [m for m in ('response_mode', 'request_uri') + (('username',) if PROFILE != 'v1' else ()) + tuple(extra_metadata) if m not in cfg['metadata']]
    return cfg

def models(slug, redirect_uris, base='reference-oidc-code-confidential.json'):
    """(strict, relaxed) model files for this deployment: the frozen model with C1 set to the registered redirect URIs."""
    m = json.load(open(os.path.join(TOOL, 'config', base)))
    for c in m['constraints']:
        if c['id'] == 'C1': c['values'] = list(redirect_uris)
    strict = os.path.join(ROOT, MODELS, slug + '.json'); json.dump(m, open(strict, 'w'), indent=1)
    drop = {'T1': {'state', 'nonce'}, 'T2': {'state'}, 'T3': {'state'}, 'T4': {'Authorization'}}
    for t in m['transitions']: t['required'] = [f for f in t.get('required', []) if f not in drop.get(t['id'], set())]
    m['constraints'] = [c for c in m['constraints'] if c.get('profile') != 'strict']
    relaxed = os.path.join(ROOT, MODELS, slug + '.relaxed.json'); json.dump(m, open(relaxed, 'w'), indent=1)
    return strict, relaxed

def flow(*args, proxy=True):
    cmd = [DRIVER_PY, APP_FLOW] + (['--proxy', 'http://127.0.0.1:8081'] if proxy else []) + list(args)
    return subprocess.run(cmd, capture_output=True, text=True, timeout=180)

def run(name, cfg, start_client, port, scenario, cid, login_url, callback_path, ports=(8081, 8082)):
    """One run. scenario: 'conforming' or 'login-csrf' (attacker's login outside the capture, victim opens the callback)."""
    d = os.path.join(ROOT, RUNS, name); os.makedirs(d, exist_ok=True)
    for f in ('events.jsonl', 'idp-events.json', 'browser.log'):
        if os.path.exists(os.path.join(d, f)): os.remove(os.path.join(d, f))
    json.dump(cfg, open(os.path.join(d, 'config.json'), 'w'), indent=1)
    for p in ports + (port,): kill_port(p)
    time.sleep(1)
    proxy = subprocess.Popen([JAVA, '-cp', JAR, 'eu.fbk.msclogger.StandaloneProxy', f'{RUNS}/{name}/config.json'], cwd=ROOT,
                             stdout=open(os.path.join(d, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)
    time.sleep(1.5)
    client = start_client(d)
    ok = wait(port)
    log = '' if ok else 'CLIENT NOT READY\n'
    setup_realm.events(cid)
    if scenario == 'conforming':
        out = flow('--start', login_url, '--callback-path', callback_path); log += out.stdout + out.stderr[-1500:]
    elif scenario == 'login-csrf':
        att = flow('--start', login_url, '--callback-path', callback_path, '--capture-code', proxy=False)
        code = next((l.split(': ', 1)[1] for l in att.stdout.splitlines() if l.startswith('captured-code:')), '')
        state = next((l.split(': ', 1)[1] for l in att.stdout.splitlines() if l.startswith('captured-state:')), '')
        log += 'attacker: ' + ('code and state captured' if code else 'CAPTURE FAILED ' + att.stdout[-300:] + att.stderr[-300:]) + '\n'
        setup_realm.events(cid)
        q = {'code': code}
        if state: q['state'] = state
        out = flow('--start', login_url, '--callback-path', callback_path, '--deliver-callback', urllib.parse.urlencode(q))
        log += out.stdout + out.stderr[-1500:]
    open(os.path.join(d, 'browser.log'), 'w').write(log)
    time.sleep(1)
    json.dump(setup_realm.events(cid), open(os.path.join(d, 'idp-events.json'), 'w'))
    client.terminate(); proxy.terminate()
    for p in ports + (port,): kill_port(p)

def checker(model, runs):
    out = os.path.join(ROOT, RUNS, '_report.json')
    subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', model] + runs + ['--json', out], cwd=ROOT,
                   check=True, stdout=subprocess.DEVNULL)
    return {os.path.basename(os.path.dirname(x['run'])): sorted({v['code'] for v in x['violations']}) for x in json.load(open(out))}

def summarize(slug, releases, scenarios, strict, relaxed, requirement):
    # v2: the requirement that the revision added for the cases that v1 missed (RESULTS-v2.md)
    requirement = V2_REQUIREMENT.get(slug, requirement) if PROFILE != 'v1' else requirement
    sfx = '' if PROFILE == 'v1' else '-' + PROFILE
    rows = []
    for rel in releases:
        for sc in scenarios:
            for k in range(1, REPS + 1):
                n = f'{slug}-{rel}-{sc}-{k}'; d = os.path.join(ROOT, RUNS, n)
                if not os.path.exists(os.path.join(d, 'idp-events.json')): continue
                b = open(os.path.join(d, 'browser.log')).read()
                oc = [l for l in b.splitlines() if l.startswith('outcome:')]
                rows.append(dict(run=n, release=rel, scenario=sc, outcome=oc[-1][9:90] if oc else 'no outcome',
                                 idp=json.load(open(os.path.join(d, 'idp-events.json'))), attacker='CAPTURE FAILED' not in b))
    files = [os.path.join(RUNS, r['run'], 'events.jsonl') for r in rows]
    cs, cr = checker(strict, files), checker(relaxed, files)
    for r in rows: r['strict'], r['relaxed'] = cs.get(r['run'], ['NO REPORT']), cr.get(r['run'], ['NO REPORT'])
    json.dump(rows, open(os.path.join(HERE, f'{slug}-report{sfx}.json'), 'w'), indent=1)
    lines = [f'# {slug}', '', '| Release | Scenario | Runs | Code-to-token (IdP) | Outcome | Strict profile | Relaxed profile |', '|---|---|---|---|---|---|---|']
    for rel in releases:
        for sc in scenarios:
            rs = [r for r in rows if r['release'] == rel and r['scenario'] == sc]
            col = lambda f: ' / '.join(sorted({f(r) for r in rs}))
            lines.append(f"| {rel} | {sc} | {len(rs)} | {col(lambda r: ','.join(r['idp']) or 'none')} | {col(lambda r: r['outcome'])} | "
                         f"{col(lambda r: ', '.join(r['strict']) or 'none')} | {col(lambda r: ', '.join(r['relaxed']) or 'none')} |")
    aff, fix = releases
    for prof in ('strict', 'relaxed'):
        a = sum(f'constraint:{requirement}' in r[prof] for r in rows if r['release'] == aff and r['scenario'] != 'conforming')
        f = sum(f'constraint:{requirement}' in r[prof] for r in rows if r['release'] == fix and r['scenario'] != 'conforming')
        conf = sum(bool(r[prof]) for r in rows if r['scenario'] == 'conforming')
        lines.append(f'\n{prof}: {requirement} in affected attack runs {a}/{REPS}, in fixed attack runs {f}/{REPS}; flagged conforming runs {conf}')
    open(os.path.join(HERE, f'{slug}-results{sfx}.md'), 'w').write('\n'.join(lines) + '\n'); print('\n'.join(lines))


# ---- SAML -----------------------------------------------------------------------------------------------------------
SAML_BROWSER = os.path.join(ROOT, 'clients', 'saml_browser.py')

def ensure_saml_client(cid, acs, sign_response=True, sign_assertion=True, email_attribute=False):
    tok = setup_realm.admin()
    c = {'clientId': cid, 'protocol': 'saml', 'enabled': True, 'redirectUris': [acs], 'frontchannelLogout': False,
         'attributes': {'saml.client.signature': 'false', 'saml.server.signature': str(sign_response).lower(),
                        'saml.assertion.signature': str(sign_assertion).lower(), 'saml.force.post.binding': 'true',
                        'saml_force_name_id_format': 'false', 'saml_name_id_format': 'username', 'saml_assertion_consumer_url_post': acs}}
    _, found = setup_realm.call('GET', f'/admin/realms/msc-study/clients?clientId={cid}', token=tok)
    if found: st, _ = setup_realm.call('PUT', f'/admin/realms/msc-study/clients/{found[0]["id"]}', c, tok)
    else: st, _ = setup_realm.call('POST', '/admin/realms/msc-study/clients', c, tok)
    assert st in (201, 204), st
    if email_attribute:      # an AttributeStatement with the email (some SPs, e.g. GPUStack 2.2.2, require one)
        _, found = setup_realm.call('GET', f'/admin/realms/msc-study/clients?clientId={cid}', token=tok)
        base = f'/admin/realms/msc-study/clients/{found[0]["id"]}/protocol-mappers/models'
        _, ms = setup_realm.call('GET', base, token=tok)
        if not any(m['name'] == 'email' for m in ms or []):
            st, _ = setup_realm.call('POST', base, {'name': 'email', 'protocol': 'saml', 'protocolMapper': 'saml-user-property-mapper',
                                     'config': {'user.attribute': 'email', 'attribute.name': 'email', 'attribute.nameformat': 'Basic'}}, tok)
            assert st == 201, st

def idp_cert_pem():
    x = urllib.request.urlopen(ISSUER + '/protocol/saml/descriptor', timeout=10).read().decode()
    b = re.findall(r'X509Certificate>([^<]+)<', x)[0]
    return '-----BEGIN CERTIFICATE-----\n' + '\n'.join(b[i:i + 64] for i in range(0, len(b), 64)) + '\n-----END CERTIFICATE-----\n'

def saml_logger_config(name, port, login, acs, app):
    cfg = json.load(open(os.path.join(DOCS, 'msc-drawer-conformance-saml', 'config', 'saml-keycloak.json')))
    cfg['webapp'] = ''; cfg['eventLog'] = f'{RUNS}/{name}/events.jsonl'; cfg['sessionId'] = 'unseen-' + name
    cfg['endpoints'] = [e for e in cfg['endpoints'] if e['actor'] != 'SP'] + [
        {'actor': 'SP', 'host': f'localhost:{port}', 'path': login, 'methods': ['GET']},
        {'actor': 'SP', 'host': f'localhost:{port}', 'path': acs, 'methods': ['POST'], 'contentTypes': ['application/x-www-form-urlencoded']},
        {'actor': 'SP', 'host': f'localhost:{port}', 'path': app, 'methods': ['GET']}]
    for l in cfg['labels']:
        if l['label'] == 'ACS': l['path'] = acs
        if l['label'] == 'AppAccess': l['path'] = app
        if l['label'] in ('LoginInit', 'AuthnRedirect'): l['path'] = login
    return cfg

def signer(realm):
    """(entity ID, SHA-256 of the signing certificate) of a Keycloak realm, as the Logger records the Signer."""
    x = urllib.request.urlopen(f'http://localhost:8080/realms/{realm}/protocol/saml/descriptor', timeout=10).read().decode()
    b = re.findall(r'X509Certificate>([^<]+)<', x)[0]
    return f'http://localhost:8080/realms/{realm}', hashlib.sha256(base64.b64decode(b)).hexdigest()

def saml_models(slug, acs_urls, trusted_realms=None):
    """The frozen SAML model with C1 set to the SP's ACS and, for an SP that trusts more IdPs, trustedSigners set to
    them (deployment configuration, as C1)."""
    m = json.load(open(os.path.join(TOOL, 'config', 'reference-saml-sso.json')))
    for c in m['constraints']:
        if c['id'] == 'C1': c['values'] = list(acs_urls)
    if trusted_realms:
        m['trustedSigners'] = {e: [f] for e, f in map(signer, trusted_realms)}
    p = os.path.join(ROOT, MODELS, slug + '.json'); json.dump(m, open(p, 'w'), indent=1)
    return p, p     # the relaxed profile drops OIDC fields only: the SAML model is the same

def saml_run(name, cfg, start_client, port, sp, transform, cid):
    d = os.path.join(ROOT, RUNS, name); os.makedirs(d, exist_ok=True)
    for f in ('events.jsonl', 'idp-events.json', 'browser.log'):
        if os.path.exists(os.path.join(d, f)): os.remove(os.path.join(d, f))
    json.dump(cfg, open(os.path.join(d, 'config.json'), 'w'), indent=1)
    for p in (8081, 8082, port): kill_port(p)
    time.sleep(1)
    proxy = subprocess.Popen([JAVA, '-cp', JAR, 'eu.fbk.msclogger.StandaloneProxy', f'{RUNS}/{name}/config.json'], cwd=ROOT,
                             stdout=open(os.path.join(d, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)
    time.sleep(1.5)
    client = start_client(d); wait(port, tries=120)
    out = subprocess.run([DRIVER_PY, SAML_BROWSER, '--proxy', 'http://127.0.0.1:8081'] + sp + ['--transform'] + transform,
                         capture_output=True, text=True, timeout=180)
    open(os.path.join(d, 'browser.log'), 'w').write(out.stdout + out.stderr[-1500:])
    json.dump([], open(os.path.join(d, 'idp-events.json'), 'w'))
    client.terminate(); proxy.terminate()
    for p in (8081, 8082, port): kill_port(p)
