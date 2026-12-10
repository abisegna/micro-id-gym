"""Shared harness of the IdP-side study (PROTOCOL.md of ../msc-drawer-full-coverage, Amendment 6; PREDICTIONS-IDP.md).
The system under test is the authorization server / IdP, on its affected and fixed release. A scripted browser
(requests, through the MSC Logger proxy on 8091) and, where the case needs it, a scripted Client (through 8092) drive
the flows. Outcomes come from the responses of the IdP. MSC_DEV=1 for development runs; JAR selects the Logger build."""
import json, os, subprocess, sys, time, urllib.parse
import requests

HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE); DOCS = os.path.dirname(ROOT)
TOOL = os.path.join(DOCS, '..', 'frontend', 'msc-logger-2')
JAR = os.environ.get('JAR', os.path.join(ROOT, 'tools', 'msc-logger-v3.jar'))
JAVA = os.path.join(subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
UA_PORT, CLIENT_PORT = int(os.environ.get('UA_PORT', '8091')), int(os.environ.get('CLIENT_PORT', '8092'))
RUNS = os.path.join(ROOT, 'runs'); MODELS = os.path.join(ROOT, 'models')
for d in (RUNS, MODELS): os.makedirs(d, exist_ok=True)
REPS = 5
FROZEN = json.load(open(os.path.join(DOCS, 'msc-drawer-full-coverage', 'FROZEN-v3.json')))


def check_frozen():
    import hashlib
    if os.environ.get('MSC_DEV'): print('MSC_DEV: frozen hashes not checked (development run)'); return
    sha = lambda p: hashlib.sha256(open(p, 'rb').read()).hexdigest()
    assert os.path.abspath(JAR) == os.path.abspath(os.path.join(DOCS, '..', FROZEN['jarPath'])), 'evaluation runs use the frozen v3 jar'
    assert sha(JAR) == FROZEN['jar'], 'jar differs from FROZEN-v3.json'
    for m, hv in FROZEN['models'].items(): assert sha(os.path.join(TOOL, m)) == hv, m + ' differs from FROZEN-v3.json'
METADATA = ['response_type', 'client_id', 'redirect_uri', 'scope', 'state', 'nonce', 'code', 'grant_type', 'access_token',
            'id_token', 'refresh_token', 'token_type', 'error', 'error_description', 'Authorization', 'Location',
            'code_challenge', 'code_challenge_method', 'code_verifier', 'prompt', 'request_uri', 'resource']


def kill_port(port):
    for p in subprocess.run(['lsof', '-ti', f'tcp:{port}', '-sTCP:LISTEN'], capture_output=True, text=True).stdout.split():
        subprocess.run(['kill', p])


def wait(url, tries=120):
    for _ in range(tries):
        try: requests.get(url, timeout=2); return True
        except Exception: time.sleep(0.5)
    return False


def logger_config(name, as_host, as_paths, client_host, client_paths, labels):
    """as_paths: {path: methods}; labels: extra label rules. T2 = a redirect of the AS that carries a code, an error or a
    token (Location), on any of its paths."""
    eps = [{'actor': 'AS', 'host': as_host, 'path': p, 'methods': m} for p, m in as_paths.items()]
    eps += [{'actor': 'Client', 'host': client_host, 'path': p, 'methods': m} for p, m in client_paths.items()]
    lab = list(labels)
    for g in ('Response', 'Error'):
        lab.append({'label': 'AuthResponse', 'generic': g, 'requiredParams': ['Location'],
                    'anyParams': ['code', 'error', 'id_token', 'access_token', 'SAMLResponse']})
    return {'protocol': 'OIDC', 'sessionId': 'idp-' + name, 'webapp': '', 'eventLog': f'runs/{name}/events.jsonl',
            'keepAnomalous': True, 'defaultSource': 'User-Agent', 'listeners': {str(UA_PORT): 'User-Agent', str(CLIENT_PORT): 'Client'},
            'metadata': METADATA, 'endpoints': eps, 'labels': lab}


def browser():
    s = requests.Session()
    s.proxies = {'http': f'http://127.0.0.1:{UA_PORT}'}
    s.trust_env = False
    return s


def client_session():
    s = requests.Session()
    s.proxies = {'http': f'http://127.0.0.1:{CLIENT_PORT}'}
    s.trust_env = False
    return s


def follow(s, url, stop_hosts, max_hops=12):
    """GET url and follow redirects while they stay off stop_hosts (the Client and any other site the AS may send the
    browser to); returns the list of (status, url, Location)."""
    hops = []
    for _ in range(max_hops):
        r = s.get(url, allow_redirects=False, timeout=30)
        loc = r.headers.get('Location')
        hops.append((r.status_code, url.split('?')[0], loc))
        if not (r.is_redirect and loc): break
        nxt = urllib.parse.urljoin(url, loc)
        if urllib.parse.urlsplit(nxt).netloc in stop_hosts or urllib.parse.urlsplit(nxt).netloc not in s._own: break
        url = nxt
    return hops


def run(name, cfg, start_server, server_url, scenario_fn, out):
    if not out: check_frozen()
    d = os.path.join(RUNS, name); os.makedirs(d, exist_ok=True)
    for f in ('events.jsonl', 'outcome.json'):
        if os.path.exists(os.path.join(d, f)): os.remove(os.path.join(d, f))
    cfg = dict(cfg, eventLog=f'runs/{name}/events.jsonl', sessionId='idp-' + name)
    json.dump(cfg, open(os.path.join(d, 'config.json'), 'w'), indent=1)
    for p in (UA_PORT, CLIENT_PORT): kill_port(p)
    time.sleep(0.5)
    proxy = subprocess.Popen([JAVA, '-cp', JAR, 'eu.fbk.msclogger.StandaloneProxy', f'runs/{name}/config.json'], cwd=ROOT,
                             stdout=open(os.path.join(d, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)
    srv = start_server(d)
    ok = wait(server_url)
    time.sleep(1)
    try:
        outcome = scenario_fn() if ok else {'error': 'server not ready'}
    except Exception as e:
        outcome = {'error': repr(e)}
    json.dump(outcome, open(os.path.join(d, 'outcome.json'), 'w'), indent=1)
    time.sleep(1)
    if srv is not None: srv.terminate()
    proxy.terminate()
    for p in (UA_PORT, CLIENT_PORT): kill_port(p)
    out.append(name)
    return outcome


def model(slug, base, params):
    """The model for this deployment: base model with the values of the given constraints set."""
    m = json.load(open(os.path.join(TOOL, 'config', base)))
    for c in m['constraints']:
        if c['id'] in params: c['values'] = params[c['id']]
    p = os.path.join(MODELS, slug + '.json'); json.dump(m, open(p, 'w'), indent=1)
    return p


def checker(model_path, names):
    out = os.path.join(RUNS, '_report-' + os.path.basename(model_path))   # one per model: cases may run in parallel
    subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', model_path]
                   + [os.path.join(RUNS, n, 'events.jsonl') for n in names] + ['--json', out], cwd=ROOT, check=True,
                   stdout=subprocess.DEVNULL)
    return {os.path.basename(os.path.dirname(x['run'])): sorted({v['code'] for v in x['violations']}) for x in json.load(open(out))}


def summarize(slug, releases, scenarios, model_path, requirement, attack, names):
    rep = checker(model_path, names)
    rows = []
    for n in names:
        rel = next(r for r in releases if f'-{r}-' in n)
        sc = next(s for s in scenarios if f'-{s}-' in n)
        oc = json.load(open(os.path.join(RUNS, n, 'outcome.json')))
        rows.append({'run': n, 'release': rel, 'scenario': sc, 'outcome': oc.get('summary', oc.get('error', '')), 'violations': rep.get(n, ['NO REPORT'])})
    json.dump(rows, open(os.path.join(HERE, f'{slug}-report.json'), 'w'), indent=1)
    lines = [f'# {slug}', '', f'Requirement predicted: {requirement}. Model: `{os.path.relpath(model_path, ROOT)}`.', '',
             '| Run | Release | Scenario | Outcome | Violations |', '|---|---|---|---|---|']
    for r in rows: lines.append(f"| {r['run']} | {r['release']} | {r['scenario']} | {r['outcome']} | {', '.join(r['violations']) or 'none'} |")
    cnt = lambda rel, sc: sum(1 for r in rows if r['release'] == rel and r['scenario'] == sc and f'constraint:{requirement}' in r['violations'])
    tot = lambda rel, sc: sum(1 for r in rows if r['release'] == rel and r['scenario'] == sc)
    aff, fix = releases[0], releases[1]
    flagged = sum(1 for r in rows if r['scenario'] == 'conforming' and r['violations'] and r['violations'] != ['NO REPORT'])
    summary = f'{requirement} in affected {attack} runs {cnt(aff, attack)}/{tot(aff, attack)}, in fixed {attack} runs {cnt(fix, attack)}/{tot(fix, attack)}; flagged conforming runs {flagged}'
    lines += ['', summary]
    open(os.path.join(HERE, f'{slug}-results.md'), 'w').write('\n'.join(lines) + '\n')
    print(summary)
    return rows
