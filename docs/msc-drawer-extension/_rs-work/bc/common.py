"""Helpers shared by the case drivers of tag bc: Logger proxy, Checker, HTTP through the proxy, verdict table.
Nothing here writes a token or a secret to disk: tokens stay in variables, events.jsonl holds claims and tags."""
import json, os, signal, socket, ssl, subprocess, time, urllib.parse, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..', '..', '..', '..'))
JAR = os.path.join(REPO, 'frontend', 'msc-logger-2', 'msc-logger-2.jar')
CFG = os.path.join(REPO, 'frontend', 'msc-logger-2', 'config')
JAVA = os.path.join(subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
CTX = ssl._create_unverified_context()


def sh(*a, **k):
    return subprocess.run(a, capture_output=True, text=True, **k)


def wait_port(port, secs=60):
    for _ in range(secs * 5):
        try:
            socket.create_connection(('127.0.0.1', port), 1).close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def proxy_start(run_dir, config, port):
    os.makedirs(run_dir, exist_ok=True)
    json.dump(config, open(os.path.join(run_dir, 'config.json'), 'w'), indent=1)
    log = open(os.path.join(run_dir, 'proxy.log'), 'w')
    p = subprocess.Popen([JAVA, '-cp', JAR, 'eu.fbk.msclogger.StandaloneProxy', 'config.json'], cwd=run_dir, stdout=log, stderr=log)
    if not wait_port(port, 20):
        raise RuntimeError('proxy not listening on %d' % port)
    return p


def proxy_stop(p):
    time.sleep(1.2)
    p.send_signal(signal.SIGTERM)
    try:
        p.wait(10)
    except subprocess.TimeoutExpired:
        p.kill()


def check(model, run_dir):
    """Runs the Checker with paths relative to the directory of tag bc, so that the report holds no absolute path."""
    out = os.path.join(run_dir, 'checker-report.json')
    rel = lambda x: os.path.relpath(x, HERE)
    model_arg = model if os.path.isabs(model) and not model.startswith(HERE) else rel(model)
    sh(JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', model_arg, rel(os.path.join(run_dir, 'events.jsonl')), '--json', rel(out), cwd=HERE)
    return json.load(open(out))[0]


def http(method, url, body=None, headers=None, proxy=None, timeout=30):
    """Returns (status, body text). proxy = port of the Logger on 127.0.0.1, or None for a direct request."""
    h = dict(headers or {})
    data = body.encode() if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    handlers = [urllib.request.ProxyHandler({'http': 'http://127.0.0.1:%d' % proxy} if proxy else {}), urllib.request.HTTPSHandler(context=CTX)]

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    op = urllib.request.build_opener(*handlers, NoRedirect)
    try:
        r = op.open(req, timeout=timeout)
        return r.status, r.read().decode(errors='replace'), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors='replace'), dict(e.headers)


def form(d):
    return urllib.parse.urlencode(d)


def codes(rep):
    return sorted({v['code'].replace('constraint:', '') for v in rep.get('violations', [])})


def tabulate(case_dir, releases, req, out='verdicts.txt'):
    """Reads every runs/<release>-<scenario>-<n>/checker-report.json of the case and writes the cell table.
    req = the requirement of the advisory (id, or list of ids: the advisory's requirement is violated if any is)."""
    reqs = [req] if isinstance(req, str) else list(req)
    lines, cells = [], {}
    for rel in releases:
        for sc in ('conforming', 'attack'):
            n, hit, allc = 0, 0, []
            for i in range(1, 6):
                f = os.path.join(case_dir, 'runs', '%s-%s-%d' % (rel, sc, i), 'checker-report.json')
                if not os.path.exists(f):
                    continue
                rep = json.load(open(f))[0]
                c = codes(rep)
                n += 1
                hit += 1 if any(r in c for r in reqs) else 0
                allc.append(','.join(c) or '-')
            cells[(rel, sc)] = (hit, n)
            lines.append('%s %s: %s violated in %d/%d; codes per run: %s' % (rel, sc, '/'.join(reqs), hit, n, ' | '.join(allc)))
    a, f = releases
    ok = cells[(a, 'attack')] == (5, 5) and cells[(f, 'attack')] == (0, 5)
    conf_clean = cells[(a, 'conforming')][0] == 0 and cells[(f, 'conforming')][0] == 0 and cells[(a, 'conforming')][1] == 5 and cells[(f, 'conforming')][1] == 5
    verdict = 'DETECTED' if ok and conf_clean else 'NOT-DETECTED'
    lines.append('VERDICT (CRITERION-DECISION.md: %s 5/5 attack affected, 0/5 attack fixed; conforming runs do not violate it): %s' % ('/'.join(reqs), verdict))
    open(os.path.join(case_dir, out), 'w').write('\n'.join(lines) + '\n')
    return verdict, lines
