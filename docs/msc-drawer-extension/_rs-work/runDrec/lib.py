"""Shared helpers for the runDrec gosaml2 cases. Adapted from saml-go/saml_go_lib.py (read-only there).
Ports 12600 (SP) / 12601 (MSC Logger listener). Own Keycloak realm msc-rs-runDrec. Reference jar read only.
Secrets (test user password) read from the scratchpad file, never written to the repository."""
import hashlib, json, os, base64, re, shutil, subprocess, time, urllib.request, urllib.error
HERE = os.path.dirname(os.path.abspath(__file__))
# repo root (micro-id-gym) derived from this file's location; no absolute user path is hard-coded.
REPO = os.path.abspath(os.path.join(HERE, '..', '..', '..', '..', '..'))
DOCS = os.path.join(REPO, 'docs')
TOOL = os.path.join(REPO, 'frontend', 'msc-logger-2')
SCRATCH = os.environ.get('RUNDREC_SCRATCH', '/private/tmp/claude-501/s/326614501222/scratchpad/runDrec')
# reference jar b8bfd6fa (git 371e9ad0), extracted read-only into the scratchpad by the run.
JAR = os.environ.get('RUNDREC_JAR', os.path.join(SCRATCH, 'msc-logger-2-ref.jar'))
JAVA = os.environ.get('JAVA', shutil.which('java') or 'java')
PY = os.environ.get('RUNDREC_PY', shutil.which('python3') or 'python3')
REALM = 'msc-rs-runDrec'
KC = 'http://localhost:8080'
ISSUER = f'{KC}/realms/{REALM}'
P_PROXY = 12601
SP_PORT = 12600
REPS = 5


def sha(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest()


def realm_signer():
    x = urllib.request.urlopen(f'{ISSUER}/protocol/saml/descriptor', timeout=10).read().decode()
    b = re.findall(r'X509Certificate>([^<]+)<', x)[0]
    return ISSUER, hashlib.sha256(base64.b64decode(b)).hexdigest()


def build_model(out_path, acs_url):
    m = json.load(open(os.path.join(TOOL, 'config', 'reference-saml-sso.json')))
    e, f = realm_signer()
    for c in m['constraints']:
        if c['id'] == 'S1':
            c['values'] = [acs_url]
        if c['id'] == 'S20':
            c['map'] = {f'{ISSUER}/protocol/saml': e}
    m['trustedSigners'] = {e: [f]}
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    json.dump(m, open(out_path, 'w'), indent=1)
    return out_path


def logger_config(run_dir, cid, sp_port=SP_PORT):
    cfg = json.load(open(os.path.join(DOCS, 'msc-drawer-conformance-saml', 'config', 'saml-keycloak.json')))
    cfg['listeners'] = {str(P_PROXY): 'User-Agent'}
    cfg['webapp'] = ''
    cfg['eventLog'] = 'events.jsonl'
    cfg['sessionId'] = 'runDrec-' + os.path.basename(run_dir)
    cfg['endpoints'] = [e for e in cfg['endpoints'] if e['actor'] != 'SP'] + [
        {'actor': 'SP', 'host': f'localhost:{sp_port}', 'path': '/login', 'methods': ['GET']},
        {'actor': 'SP', 'host': f'localhost:{sp_port}', 'path': '/acs', 'methods': ['POST'],
         'contentTypes': ['application/x-www-form-urlencoded']},
        {'actor': 'SP', 'host': f'localhost:{sp_port}', 'path': '/app', 'methods': ['GET']}]
    for e in cfg['endpoints']:
        if e['actor'] == 'IdP':
            e['path'] = e['path'].replace('msc-study', REALM)
    for l in cfg['labels']:
        if 'path' in l:
            l['path'] = l['path'].replace('msc-study', REALM)
    for k in ('SignedSubjectNameID', 'username'):
        if k not in cfg['metadata']:
            cfg['metadata'].append(k)
    return cfg


def start_proxy(run_dir, cfg):
    cfgp = os.path.join(run_dir, 'config.json')
    json.dump(cfg, open(cfgp, 'w'), indent=1)
    return subprocess.Popen([JAVA, '-cp', JAR, 'eu.fbk.msclogger.StandaloneProxy', cfgp], cwd=run_dir,
                            stdout=open(os.path.join(run_dir, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)


def checker(model, events, out):
    subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', model, events, '--json', out],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    rep = json.load(open(out))
    rep = rep[0] if isinstance(rep, list) else rep
    json.dump(rep, open(out, 'w'), indent=1)
    return rep


def failed(rep):
    return sorted({c['id'] for c in rep.get('constraints', []) if c.get('status') == 'fail'})


def wait_port(port, path='/', tries=60):
    for _ in range(tries):
        try:
            urllib.request.urlopen(f'http://127.0.0.1:{port}{path}', timeout=2)
            return True
        except urllib.error.HTTPError:
            return True
        except Exception:
            time.sleep(0.5)
    return False


def read_secrets():
    return dict(l.strip().split('=', 1) for l in open(os.path.join(SCRATCH, 'secrets.env')) if '=' in l)
