#!/usr/bin/env python3
"""Shared helpers for the tok4 presented-token re-recording cases.

Each case driver: starts the local PyJWT IdP once, for each release brings up the real product,
and for each (release x conforming/attack) runs 5 times: it starts the MSC Logger StandaloneProxy
(current HEAD jar) with a presentedTokens configuration, presents the token through the proxy,
stops the proxy so events.jsonl flushes, scrubs the token value, then runs the Checker with the
case model to produce checker-report.json. Nothing secret is written under the repo.
"""
import json, os, socket, subprocess, time, hashlib, base64, urllib.request, urllib.parse, urllib.error, signal

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..', '..', '..', '..'))
JAR = '/private/tmp/claude-501/s/326614501222/scratchpad/runA1112/msc-logger-2-PINNED.jar'
VENVPY = '/private/tmp/claude-501/s/326614501222/scratchpad/runA1112/venv/bin/python'
SCRATCH = '/private/tmp/claude-501/s/326614501222/scratchpad/runA1112'
IDP_PORT = 12250
IDP_ISSUER_HOST = 'http://host.docker.internal:%d' % IDP_PORT   # reachable by containers
IDP_ISSUER_LOCAL = 'http://127.0.0.1:%d' % IDP_PORT             # reachable by host processes
JWKS_LOCAL = IDP_ISSUER_LOCAL + '/jwks'


def java():
    return subprocess.run(['/usr/libexec/java_home', '-v', '17'],
                          capture_output=True, text=True).stdout.strip() + '/bin/java'


def jar_sha(p=JAR):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest()


def kill_port(port):
    for pid in subprocess.run(['lsof', '-ti', 'tcp:%d' % port, '-sTCP:LISTEN'],
                              capture_output=True, text=True).stdout.split():
        subprocess.run(['kill', pid])


def port_ready(port, host='127.0.0.1', tries=120, delay=0.5):
    for _ in range(tries):
        try:
            socket.create_connection((host, port), timeout=1).close()
            return True
        except OSError:
            time.sleep(delay)
    return False


def http(method, url, headers=None, body=None, proxy=None, timeout=30):
    data = body if isinstance(body, (bytes, type(None))) else body.encode()
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({'http': proxy} if proxy else {}))
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, r.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode('utf-8', 'replace')
    except Exception as e:
        return 'no-response: %s: %s' % (type(e).__name__, e), ''


def wait_http(url, ok=(200,), tries=180, delay=0.5, headers=None):
    for _ in range(tries):
        s, _ = http('GET', url, headers=headers, timeout=5)
        if s in ok:
            return True
        time.sleep(delay)
    return False


def start_idp(logpath, port=IDP_PORT, issuer=IDP_ISSUER_HOST):
    kill_port(port)
    p = subprocess.Popen([VENVPY, os.path.join(HERE, 'idp.py'), 'serve', str(port), issuer],
                         stdout=open(logpath, 'w'), stderr=subprocess.STDOUT)
    wait_http('http://127.0.0.1:%d/.well-known/openid-configuration' % port)
    return p


def mint(claims, alg='RS256', bad_sig=False, port=IDP_PORT):
    q = urllib.parse.urlencode({'claims': json.dumps(claims), 'alg': alg, 'bad_sig': '1' if bad_sig else '0'})
    s, b = http('GET', 'http://127.0.0.1:%d/mint?' % port + q)
    if s != 200:
        raise RuntimeError('mint failed: %s %s' % (s, b[:200]))
    return json.loads(b)['access_token']


def claims_of(tok):
    p = tok.split('.')[1]
    return json.loads(base64.urlsafe_b64decode(p + '=' * (-len(p) % 4)))


def logger_config(outdir, session, listener_port, actor, endpoints, labels, presented, metadata=None):
    cfg = {'protocol': 'OIDC', 'sessionId': session, 'webapp': '', 'eventLog': 'events.jsonl',
           'keepAnomalous': True, 'defaultSource': actor, 'listeners': {str(listener_port): actor},
           'endpoints': endpoints, 'labels': labels,
           'metadata': metadata or ['Authorization', 'Content-Type', 'error', 'errors', 'error_description',
                                     'code', 'message', 'WWW-Authenticate'],
           'presentedTokens': presented}
    json.dump(cfg, open(os.path.join(outdir, 'logger-config.json'), 'w'), indent=1)
    return os.path.join(outdir, 'logger-config.json')


class Proxy:
    def __init__(self, cfg_path, outdir, listener_port):
        self.outdir, self.port = outdir, listener_port
        ev = os.path.join(outdir, 'events.jsonl')
        if os.path.exists(ev):
            os.remove(ev)
        kill_port(listener_port)
        time.sleep(0.3)
        self.p = subprocess.Popen([java(), '-cp', JAR, 'eu.fbk.msclogger.StandaloneProxy', 'logger-config.json'],
                                  cwd=outdir, stdout=open(os.path.join(outdir, 'proxy.log'), 'w'),
                                  stderr=subprocess.STDOUT)
        port_ready(listener_port, tries=60)
        time.sleep(0.7)
        self.proxy = 'http://127.0.0.1:%d' % listener_port

    def stop(self):
        time.sleep(1.2)
        self.p.terminate()
        try:
            self.p.wait(10)
        except subprocess.TimeoutExpired:
            self.p.kill()


def scrub(outdir, secrets):
    for f in os.listdir(outdir):
        p = os.path.join(outdir, f)
        if not os.path.isfile(p):
            continue
        try:
            t = open(p).read()
        except (UnicodeDecodeError, IsADirectoryError):
            continue
        t2 = t
        for s in secrets:
            if s and len(s) > 6:
                tag = 'redacted:sha256:' + hashlib.sha256(s.encode()).hexdigest()[:12]
                t2 = t2.replace(s, tag).replace(urllib.parse.quote(s, safe=''), tag)
        if t2 != t:
            open(p, 'w').write(t2)


def write_model(path, to, paths, aud=None, iss=None, keep=('R2', 'R3', 'R4', 'R5'),
                served_status='2\\d\\d', denied_fields=('error', 'errors'), name='', aud_missing='fail'):
    """Build a presented-token model (R1-R6) with deployment values; `keep` lists the message
    constraints that apply to the party (R1 aud, R2 iss, R3 time, R4 alg, R5 signature). R6
    (notServedIfViolated) lists exactly those, and is the requirement that separates releases."""
    allc = {
        'R1': {'id': 'R1', 'type': 'presented', 'field': 'presented_token.aud', 'values': aud or [],
               'multiValued': True, 'missing': aud_missing,
               'description': 'The aud of the presented token identifies the party that consumes it (RFC 9068 S4; RFC 8707 S2; RFC 7519 S4.1.3; OIDC Core 3.1.3.7 step 3)'},
        'R2': {'id': 'R2', 'type': 'presented', 'field': 'presented_token.iss', 'values': iss or [],
               'missing': 'fail',
               'description': 'The iss of the presented token is the issuer that the party trusts (OIDC Core 3.1.3.7 step 2; RFC 9068 S4)'},
        'R3': {'id': 'R3', 'type': 'presented', 'field': 'presented_token.time', 'values': ['valid'],
               'description': 'The presented token is within its validity at the time of presentation (RFC 9068 S4; RFC 7519 S4.1.4-4.1.5; OIDC Core 3.1.3.7 step 9)'},
        'R4': {'id': 'R4', 'type': 'presented', 'field': 'presented_token.alg', 'not': ['none', ''],
               'missing': 'fail',
               'description': 'The presented token is not an unsecured JWT: alg is not none (RFC 9068 S4; RFC 8725 S3.1-3.2)'},
        'R5': {'id': 'R5', 'type': 'presented', 'field': 'presented_token.signature', 'values': ['valid'],
               'notEvaluable': ['unverifiable'],
               'description': 'The signature of the presented token verifies under the keys of the issuer (OIDC Core 3.1.3.7 step 6; RFC 9068 S4; RFC 6750 S5.2)'},
    }
    cons = [allc[k] for k in keep]
    cons.append({'id': 'R6', 'type': 'notServedIfViolated', 'violated': list(keep),
                 'description': 'The party does not serve the resource in answer to a presentation that violates one of %s: the token MUST be rejected (OIDC Core 3.1.3.7; RFC 9068 S4; RFC 6750 S3.1 invalid_token)' % list(keep)})
    model = {'name': name, 'transitions': [],
             'presentation': {'to': to, 'required': True, 'paths': paths,
                              'servedStatus': served_status, 'deniedFields': list(denied_fields)},
             'constraints': cons}
    json.dump(model, open(path, 'w'), indent=1)
    return path


def run_checker(outdir, model_path):
    """Invoke the Checker from inside outdir with relative file names, so no absolute path is
    written into checker-report.json / checker.log."""
    rel_model = os.path.relpath(model_path, outdir)
    r = subprocess.run([java(), '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker',
                        rel_model, 'events.jsonl', '--json', 'checker-report.json'],
                       capture_output=True, text=True, cwd=outdir)
    open(os.path.join(outdir, 'checker.log'), 'w').write(r.stdout + r.stderr)
    return os.path.join(outdir, 'checker-report.json')


def sanitize_tree(root):
    """Replace machine-absolute prefixes with placeholders and move product/idp logs (which echo
    the JVM classpath and library path) out of the repo, so no /Users path or secret is left."""
    repo = REPO
    for dirpath, _, files in os.walk(root):
        for f in files:
            if f in ('rs-affected.log', 'rs-fixed.log', 'idp.log'):
                dst = os.path.join(SCRATCH, 'moved-logs', os.path.relpath(os.path.join(dirpath, f), root).replace('/', '_'))
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                os.replace(os.path.join(dirpath, f), dst)
    for dirpath, _, files in os.walk(root):
        for f in files:
            p = os.path.join(dirpath, f)
            try:
                t = open(p).read()
            except (UnicodeDecodeError, IsADirectoryError):
                continue
            t2 = t.replace(repo + '/', '<REPO>/').replace(repo, '<REPO>') \
                  .replace(SCRATCH + '/', '<SCRATCH>/').replace(SCRATCH, '<SCRATCH>') \
                  .replace(os.path.expanduser('~'), '<HOME>')
            if t2 != t:
                open(p, 'w').write(t2)


def verdict(outdir, cid):
    """Return the status of constraint `cid` from checker-report.json[0], plus the violation codes."""
    rep = json.load(open(os.path.join(outdir, 'checker-report.json')))[0]
    st = next((c['status'] for c in rep.get('constraints', []) if c['id'] == cid), 'absent')
    codes = [v['code'] for v in rep.get('violations', [])]
    return st, codes
