"""Measurement on unmodified open-source OIDC/OAuth Clients (PROTOCOL.md). Same harness as
../../msc-drawer-prospective (S3.10): the Client runs in Docker in the network namespace of a forwarder to the Client
entry of MSC Logger, the browser is ./browser.py, the outcome is read from the Keycloak event log.

  --register [--only s,..]   one confidential Client per candidate at the local Keycloak (idempotent)
  --trial --only slug        one conforming login (Phase 1.4): MSC Logger records, MSC Checker is NOT run
  --run [--only s,..]        Phase 2: 4 scenarios x 5 runs per included Client (skips runs already recorded)
  --check [--only s,..]      MSC Checker, frozen, strict and relaxed profile, on the recorded runs
  --rerun-tag TAG            with --run/--check: separate, later rerun (Endpoint List correction, S3.12)

MSC Checker, the reference model and the relaxed-profile rule are the frozen copies in ../frozen; the harness refuses
any other jar. Images are pulled by digest; images pulled here are removed after each Client.
"""
import hashlib, json, os, re, shutil, subprocess, sys, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DOCS = os.path.dirname(ROOT)
sys.path.insert(0, os.path.join(DOCS, 'msc-drawer-conformance-apps'))
import setup_realm
KC = os.path.join(DOCS, 'msc-drawer-conformance-keycloak')
JAVA = os.path.join(os.environ.get('JAVA_HOME') or subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
FROZEN = json.load(open(os.path.join(ROOT, 'frozen', 'FROZEN.json')))
JAR = os.path.join(ROOT, 'frozen', 'msc-logger-2.jar')
MODEL = os.path.join(ROOT, 'frozen', 'reference-oidc-code-confidential.json')
OAUTH_MODEL = os.path.join(ROOT, 'frozen', 'reference-oauth-code-confidential.json')   # OAuth-only Clients, as passport-oauth2 in S3.5
PY = os.path.join(DOCS, 'msc-drawer-conformance-clients', '.venv', 'bin', 'python')
SECRET = setup_realm.ENV['RP_CLIENT_SECRET']
HEX = os.urandom(16).hex()
REPS = 5
SCENARIOS = {'conforming': [], 'state-forged': ['--tamper-state'], 'state-removed': ['--drop-param', 'state'],
             'code-removed': ['--drop-param', 'code']}
FAULT = ('state-forged', 'state-removed')


def sha(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest()


for f, digest in FROZEN['sha256'].items():          # refuse anything but the frozen components
    if sha(os.path.join(ROOT, f)) != digest:
        raise SystemExit(f'refused: {f} does not match the frozen SHA-256 in frozen/FROZEN.json')
import ast  # noqa: E402  relaxed-profile rule: the definitions of the frozen script, taken verbatim (the script itself is not run)
_t = ast.parse(open(os.path.join(DOCS, 'msc-drawer-standard-profile', 'standard_profile_eval.py')).read())
_ns = {'json': json}
exec(compile(ast.Module([n for n in _t.body if (isinstance(n, ast.FunctionDef) and n.name in ('standard_model', 'standard_events'))
                         or (isinstance(n, ast.Assign) and n.targets[0].id in ('DROP', 'CRITERION'))], []), 'standard_profile_eval', 'exec'), _ns)
standard_model, standard_events = _ns['standard_model'], _ns['standard_events']


def sh(*cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def sub(x):
    if isinstance(x, str):
        return x.replace('${SECRET}', SECRET).replace('${HEX}', HEX)
    if isinstance(x, list):
        return [sub(v) for v in x]
    if isinstance(x, dict):
        return {k: sub(v) for k, v in x.items()}
    return x


def clients():
    out = {}
    for slug in sorted(os.listdir(os.path.join(ROOT, 'clients'))):
        p = os.path.join(ROOT, 'clients', slug, 'client.json')
        if os.path.exists(p):
            out[slug] = json.load(open(p))
    return out


def stop_logger():
    sh('pkill', '-f', 'eu.fbk.msclogger.StandaloneProxy')
    time.sleep(1)


def containers(c):
    return ['msc-app', 'msc-net'] + [s['name'] for s in c.get('services', [])]


def stop_app(c):
    sh('docker', 'rm', '-f', '-v', *containers(c))


def wait(port, path=None, tries=90, want=None):
    import socket
    for _ in range(tries):
        try:
            if path is None:
                socket.create_connection(('127.0.0.1', port), timeout=2).close(); return True
            st = urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f'http://localhost:{port}{path}', timeout=5).status
            if (st == want) if want else st < 500:
                return True
        except urllib.error.HTTPError as e:
            if (e.code == want) if want else e.code < 500:
                return True
        except Exception:
            pass
        time.sleep(2)
    return False


def images(c):
    return [c['image']] + [s['image'] for s in c.get('services', [])]


def start_app(slug, c, log):
    """Forwarder, services, Client; the Client listener of MSC Logger must already be up."""
    stop_app(c)
    sh('docker', 'run', '-d', '--name', 'msc-net', '--add-host', 'host.docker.internal:host-gateway', '-p', f"127.0.0.1:{c['port']}:{c['cport']}",
       'alpine/socat:1.8.0.3', 'TCP-LISTEN:8080,fork,reuseaddr,bind=127.0.0.1', 'TCP:host.docker.internal:8082')
    for s in c.get('services', []):
        cmd = ['docker', 'run', '-d', '--name', s['name'], '--network', 'container:msc-net'] + (['--platform', s['platform']] if s.get('platform') else [])
        for k, v in sub(s.get('env', {})).items():
            cmd += ['-e', f'{k}={v}']
        r = sh(*(cmd + [s['image']] + sub(s.get('cmd', []))))
        log.write(f"service {s['name']}: {'started' if r.returncode == 0 else 'FAILED ' + r.stderr[-300:]}\n")
    if c.get('services'):
        time.sleep(c.get('services_wait', 15))
    envfile = os.path.join(ROOT, 'work', f'.env.{slug}')
    os.makedirs(os.path.dirname(envfile), exist_ok=True)
    with open(envfile, 'w') as f:
        f.writelines(f'{k}={v}\n' for k, v in sub(c.get('env', {})).items())
    cmd = ['docker', 'run', '-d', '--name', 'msc-app', '--network', 'container:msc-net', '--env-file', envfile] + (['--platform', c['platform']] if c.get('platform') else [])
    if c.get('entrypoint'):
        cmd += ['--entrypoint', c['entrypoint']]
    if c.get('volume'):                       # library: routing code copied to a work folder, mounted
        w = os.path.join(ROOT, 'work', slug, 'app')
        shutil.rmtree(w, ignore_errors=True)          # fresh copy at every start of the Client
        shutil.copytree(os.path.join(ROOT, 'clients', slug, c['volume']), w)
        cmd += ['-v', f"{w}:{c.get('workdir', '/app')}"] + (['-w', c.get('workdir', '/app')] if c['type'] == 'library' else [])
    r = sh(*(cmd + [c['image']] + sub(c.get('cmd', []))))
    if r.returncode:
        log.write('docker run failed: ' + r.stderr[-600:] + '\n')
    ok = r.returncode == 0 and wait(c['port'], c.get('ready'), c.get('ready_tries', 300), c.get('ready_status'))
    if ok and c.get('after'):
        a = sh(*sub(c['after']))
        ok = a.returncode == 0
        log.write('set-up command: ' + ('ok' if ok else 'failed ' + (a.stdout + a.stderr)[-400:]) + '\n')
    log.write(f"application {'ready' if ok else 'NOT READY'}\n")
    os.remove(envfile)
    return ok


def configs(slug, c, rdir):
    """Configuration of Phases 1 and 2 and reference model: only the Client's endpoints and redirection URI change."""
    cfg = json.load(open(os.path.join(KC, 'config', 'oidc-keycloak.json')))
    cfg['webapp'] = ''; cfg['eventLog'] = os.path.relpath(os.path.join(rdir, 'events.jsonl'), ROOT)
    host = f"localhost:{c['port']}"
    for e in cfg['endpoints']:
        if e['actor'] == 'Client':
            e['host'] = host; e['path'] = c['start'] if e['path'] == '/login' else c['cb']
    if c['start'] == c['cb']:
        seen, eps = set(), []
        for e in cfg['endpoints']:
            k = (e['actor'], e['path'])
            if k not in seen:
                seen.add(k); eps.append(e)
        cfg['endpoints'] = eps
    labels = []
    for l in cfg['labels']:
        if l.get('path') == '/cb':
            if c['start'] == c['cb']:
                labels += [dict(l, path=c['cb'], requiredParams=['code']), dict(l, path=c['cb'], requiredParams=['state'])]
            else:
                labels.append(dict(l, path=c['cb']))
        elif l.get('path') == '/login':
            labels.append(dict(l, path=c['start']))
        else:
            labels.append(l)
    cfg['labels'] = labels
    json.dump(cfg, open(os.path.join(rdir, 'config.json'), 'w'), indent=1)
    md = os.path.join(ROOT, 'runs', '_models'); os.makedirs(md, exist_ok=True)
    model = open(OAUTH_MODEL if c.get('model') == 'oauth' else MODEL).read().replace('http://localhost:5050/cb', f"http://{host}{c['cb']}{c.get('cb_query', '')}")
    open(os.path.join(md, slug + '.json'), 'w').write(model)
    json.dump(standard_model(json.loads(model)), open(os.path.join(md, slug + '.relaxed.json'), 'w'), indent=1)


def one(slug, c, rdir, opts, fresh):
    os.makedirs(rdir, exist_ok=True)
    for f in ('events.jsonl', 'idp-events.json'):
        if os.path.exists(os.path.join(rdir, f)):
            os.remove(os.path.join(rdir, f))
    configs(slug, c, rdir)
    stop_logger()
    proxy = subprocess.Popen([JAVA, '-cp', JAR, 'eu.fbk.msclogger.StandaloneProxy', os.path.relpath(os.path.join(rdir, 'config.json'), ROOT)],
                             cwd=ROOT, stdout=open(os.path.join(rdir, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)
    wait(8081, tries=30); wait(8082, tries=30)
    with open(os.path.join(rdir, 'app.log'), 'w') as log:
        ok = start_app(slug, c, log) if fresh else wait(c['port'], c.get('ready'), 30, c.get('ready_status'))
    setup_realm.events(c['client_id'])                       # clear the IdP event log
    pp = c.get('protected_page') or {}
    out = sh(PY, os.path.join(HERE, 'browser.py'), '--proxy', 'http://127.0.0.1:8081',
             '--start', f"http://localhost:{c['port']}{c['start']}{c.get('start_query', '').replace('${RUN}', os.urandom(8).hex())}",   # driver_start is not used: the driver follows no links
             *sub(c.get('driver', [])), '--callback-path', c['cb'], *opts,
             *(['--protected', f"http://localhost:{c['port']}{pp['path']}", '--marker', pp.get('marker', ''),
                '--protected-method', pp.get('method', 'GET')] + (['--bearer-field', pp['bearer_field']] if pp.get('bearer_field') else []) if pp.get('path') else []),
             *(['--start-method', c['start_method']] if c.get('start_method') else []),
             *(['--start-json', json.dumps(sub(c['start_body_json']))] if c.get('start_body_json') else []),
             *(['--start-form', json.dumps(sub(c['start_form']))] if c.get('start_form') else []),
             *(['--csrf', json.dumps(c['csrf'])] if c.get('csrf') else []),
             *(['--url-field', c['start_url_field']] if c.get('start_url_field') else []),
             *(['--start-link', c['start_link']] if c.get('start_link') else []),
             cwd=ROOT, timeout=300)
    open(os.path.join(rdir, 'browser.log'), 'w').write(('' if ok else 'APPLICATION NOT READY\n') + out.stdout + out.stderr[-1500:])
    time.sleep(1)
    json.dump(setup_realm.events(c['client_id']), open(os.path.join(rdir, 'idp-events.json'), 'w'))
    lg = sh('docker', 'logs', '--tail', '60', 'msc-app')
    open(os.path.join(rdir, 'app.log'), 'a').write(redact(lg.stdout[-6000:] + lg.stderr[-6000:]))
    proxy.terminate(); stop_logger()
    return ok


def redact(t):
    for v in (SECRET, HEX, setup_realm.ENV.get('TEST_USER_PASSWORD', '\0'), setup_realm.ENV.get('KC_ADMIN_PASSWORD', '\0')):
        t = t.replace(v, '[redacted]')
    return re.sub(r'(eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*)', '[jwt]', t)


def release_images(c, before):
    for ref in images(c):
        iid = sh('docker', 'image', 'inspect', '-f', '{{.Id}}', ref).stdout.strip()
        if iid and iid not in before:
            sh('docker', 'rmi', ref)


def parse(rdir):
    b = open(os.path.join(rdir, 'browser.log')).read()
    cb = [l[len('callback: '):] for l in b.splitlines() if l.startswith('callback: ')]
    pr = [l[len('protected: '):] for l in b.splitlines() if l.startswith('protected: ')]
    lp = [l[len('callback-location-params: '):] for l in b.splitlines() if l.startswith('callback-location-params: ')]
    ap = [l[len('authorization-request-params: '):] for l in b.splitlines() if l.startswith('authorization-request-params: ')]
    return dict(idp_events=json.load(open(os.path.join(rdir, 'idp-events.json'))), callback_response=cb[0] if cb else 'no callback',
                protected=pr[0] if pr else 'not checked', ready='APPLICATION NOT READY' not in b,
                callback_location_params=lp[0].split(',') if lp and lp[0] else [],
                authorization_request_params=ap[0].split(',') if ap else [])


def login_completed(c, r):
    pp = c.get('protected_page') or {}
    if pp.get('callback_location_param'):
        return pp['callback_location_param'] in r.get('callback_location_params', [])
    if not pp.get('path'):
        return None
    st, _, mk = r['protected'].partition(' ')
    return st == str(pp.get('success_status', 200)) and (not pp.get('marker') or mk.startswith('marker'))


def endpoints_seen(rdir):
    """Requests to the Client host recorded by MSC Logger in the trial login (method, path, query names)."""
    out = []
    p = os.path.join(rdir, 'events.jsonl')
    if not os.path.exists(p):
        return out
    for line in open(p):
        e = json.loads(line)
        out.append({k: e.get(k) for k in ('src', 'dst', 'label', 'http', 'anomalies') if k in e})
    return out


ARGS = sys.argv[1:]
ONLY = ARGS[ARGS.index('--only') + 1].split(',') if '--only' in ARGS else None
TAG = ARGS[ARGS.index('--rerun-tag') + 1] if '--rerun-tag' in ARGS else ''
CL = {k: v for k, v in clients().items() if not ONLY or k in ONLY}

if '--register' in ARGS:
    tok = setup_realm.admin()
    for slug, c in CL.items():
        uri = f"http://localhost:{c['port']}{c['cb']}{c.get('cb_query', '')}"
        base = f"http://localhost:{c['port']}"
        body = {'clientId': c['client_id'], 'name': c['client_id'], 'enabled': True, 'protocol': 'openid-connect',
                'standardFlowEnabled': True, 'implicitFlowEnabled': False, 'directAccessGrantsEnabled': False,
                'serviceAccountsEnabled': False, 'publicClient': False, 'secret': SECRET, 'redirectUris': [uri],
                'webOrigins': [base], 'rootUrl': base}
        status, _ = setup_realm.call('POST', '/admin/realms/msc-study/clients', body, tok)
        if status == 409:
            _, found = setup_realm.call('GET', '/admin/realms/msc-study/clients?clientId=' + c['client_id'], token=tok)
            status, _ = setup_realm.call('PUT', '/admin/realms/msc-study/clients/' + found[0]['id'], dict(found[0], **body), tok)
            print(c['client_id'], 'updated' if status == 204 else f'HTTP {status}')
        else:
            print(c['client_id'], 'created' if status == 201 else f'HTTP {status}')
    raise SystemExit(0)

if '--endpoint-lists' in ARGS:          # writes the Endpoint List of each Client into its SETUP.md (Phase 1.4)
    for slug, c in CL.items():
        if c.get('excluded'):
            continue
        d = os.path.join(ROOT, 'work', 'el', slug); os.makedirs(d, exist_ok=True)
        configs(slug, c, d)
        cfg = json.load(open(os.path.join(d, 'config.json')))
        rows = ['| Actor | Host | Path | Method(s) |', '|---|---|---|---|']
        for e in cfg['endpoints']:
            rows.append(f"| {e['actor']} | {e.get('host', '')} | `{e.get('path', '')}` | {', '.join(e.get('methods', [])) if isinstance(e.get('methods'), list) else e.get('method', '')} |")
        lab = [f"- `{l.get('label')}`: {l.get('method', '')} `{l.get('path')}`" + (f" with {', '.join(l['requiredParams'])}" if l.get('requiredParams') else '')
               for l in cfg['labels'] if l.get('path') in (c['start'], c['cb'])]
        sp = os.path.join(ROOT, 'clients', slug, 'SETUP.md'); t = open(sp).read()
        head = '## Endpoint List (filled after the trial login)'
        body = (head + '\n\nWritten before any MSC Checker run, from the frozen template '
                '`msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` '
                f"(start `{c['start']}`, callback `{c['cb']}{c.get('cb_query', '')}` on localhost:{c['port']}). "
                'Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).\n\n' + '\n'.join(rows) +
                '\n\nLabels of the Client endpoints:\n\n' + '\n'.join(lab) + '\n')
        t = t.split(head)[0].rstrip() + '\n\n' + body if head in t else t.rstrip() + '\n\n' + body
        open(sp, 'w').write(t)
        print(slug, 'Endpoint List written')
    raise SystemExit(0)

if '--trial' in ARGS:                 # Phase 1.4: one conforming login, no MSC Checker
    for slug, c in CL.items():
        before = set(sh('docker', 'images', '-q', '--no-trunc').stdout.split())
        rdir = os.path.join(ROOT, 'clients', slug, 'trial')
        t0 = time.time()
        one(slug, c, rdir, [], True)
        stop_app(c)
        r = parse(rdir)
        r['login_completed'] = login_completed(c, r)
        r['seconds'] = round(time.time() - t0)
        r['requests_recorded'] = endpoints_seen(rdir)
        json.dump(r, open(os.path.join(rdir, 'trial.json'), 'w'), indent=1)
        print(slug, json.dumps({k: r[k] for k in ('ready', 'callback_response', 'idp_events', 'protected', 'login_completed', 'seconds')}))
        if '--keep-images' not in ARGS:
            release_images(c, before)
    raise SystemExit(0)

RUNS = os.path.join(ROOT, 'runs' + ('-' + TAG if TAG else ''))
if '--run' in ARGS:
    for slug, c in CL.items():
        if c.get('excluded'):
            continue
        before = set(sh('docker', 'images', '-q', '--no-trunc').stdout.split())
        fresh = True
        for scen, opts in SCENARIOS.items():
            for k in range(1, REPS + 1):
                rdir = os.path.join(RUNS, f'{slug}-{scen}-{k}')
                if os.path.exists(os.path.join(rdir, 'idp-events.json')):
                    continue
                ok = one(slug, c, rdir, opts, fresh)
                fresh = not ok                    # restart the Client only if it was not ready
                print(slug, scen, k, json.dumps(parse(rdir)), flush=True)
        stop_app(c)
        release_images(c, before)
    raise SystemExit(0)

if '--check' in ARGS:
    rows = []
    for slug, c in CL.items():
        rs = sorted(r for r in os.listdir(RUNS) if r.startswith(slug + '-') and r[len(slug) + 1:].rsplit('-', 1)[0] in SCENARIOS) if os.path.isdir(RUNS) else []
        if not rs:
            continue
        configs(slug, c, os.path.join(RUNS, rs[0]))
        md = os.path.join(ROOT, 'runs', '_models')
        res = {}
        for prof, model in (('strict', os.path.join(md, slug + '.json')), ('relaxed', os.path.join(md, slug + '.relaxed.json'))):
            logs = []
            for r in rs:
                src = os.path.join(RUNS, r, 'events.jsonl')
                if prof == 'relaxed':
                    dst = os.path.join(ROOT, 'work', 'relaxed' + ('-' + TAG if TAG else ''), r, 'events.jsonl')
                    os.makedirs(os.path.dirname(dst), exist_ok=True); standard_events(src, dst); src = dst
                logs.append(src)
            out = os.path.join(ROOT, 'work', f'checker-{prof}-{slug}.json')
            subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', model] + logs + ['--json', out],
                           check=True, stdout=subprocess.DEVNULL, cwd=ROOT)
            for x in json.load(open(out)):
                res.setdefault(os.path.basename(os.path.dirname(x['run'])), {})[prof] = sorted({v['code'] for v in x['violations']})
        for r in rs:
            p = parse(os.path.join(RUNS, r))
            scen = r[len(slug) + 1:].rsplit('-', 1)[0]
            row = dict(client=slug, type=c['type'], scenario=scen, run=r, **p, login_completed=login_completed(c, p),
                       strict=res.get(r, {}).get('strict', []), relaxed=res.get(r, {}).get('relaxed', []))
            ok = 'CODE_TO_TOKEN' in row['idp_events']
            row['H1'] = None if scen != 'conforming' else not row['strict']
            row['H2'] = ('constraint:C7' in row['strict']) == (scen in FAULT and ok)
            row['H3'] = ('missing:T4' in row['strict']) == (not row['idp_events'])
            rows.append(row)
    json.dump(dict(frozen=FROZEN, rows=rows), open(os.path.join(ROOT, 'results', f"runs{('-' + TAG) if TAG else ''}.json"), 'w'), indent=1)
    print(len(rows), 'runs checked')
