"""Authlib 1.6.5 (CVE-2025-68158) and 1.6.6 (fixed): the login CSRF of the advisory, end to end.

In the first experiment (authlib_eval.py, scenario state-foreign-valid) the callback carried a state issued in another
session together with the victim's own code; 1.6.5 exchanged the code and then rejected the ID Token, so no login
completed. Here the scenario is the attack that the advisory describes: the attacker starts a login at the Client in
their own browser, authenticates at the IdP, and stops at the callback without delivering it; the victim's browser,
which started no login, then opens the callback with the attacker's code and state. Before 1.6.6 the cache-backed store
accepts the state although it is not bound to the victim's session, so the victim's browser ends up logged in to the
Client with the attacker's account; 1.6.6 requires the state in the session and rejects the callback.

The attacker's login does not go through the MSC Logger proxy (it happens in another browser); only the victim's
browser and the Client's server-to-server messages are captured, as in a capture taken at the victim's side.

Predictions, fixed before the runs (5 runs per release; MSC Checker frozen at fcaa97d, model unchanged):
  L1  the IdP logs a code-to-token event and the victim's browser shows a completed login exactly with 1.6.5.
  L2  MSC Checker reports T4 as missing exactly in the runs of 1.6.6.
  L3  MSC Checker reports neither C3 nor C7 in any run, since the authorization request is not in the capture.

Usage: MSC_JAR=<jar of fcaa97d> python3 evaluation/authlib_csrf_eval.py [--reuse]
Writes evaluation/authlib-csrf-report.json and evaluation/authlib-csrf-results.md.
"""
import json, os, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
JAR = os.environ.get('MSC_JAR') or os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2', 'msc-logger-2.jar')
REPS = 5


def load_helpers():
    """The helpers of authlib_eval.py (start of the Client and of the proxy, IdP events), without its main part."""
    src = open(os.path.join(HERE, 'authlib_eval.py')).read()
    head = src[:src.index("if '--smoke' in sys.argv:")]
    g = {'__file__': os.path.join(HERE, 'authlib_eval.py'), '__name__': 'ae'}
    exec(compile(head, 'authlib_eval.py', 'exec'), g)
    return g


ae = load_helpers()
setup_realm = ae['setup_realm']


def run(venv, name):
    d = os.path.join(ROOT, 'runs', name)
    os.makedirs(d, exist_ok=True)
    for f in ('events.jsonl', 'idp-events.json'):
        if os.path.exists(os.path.join(d, f)):
            os.remove(os.path.join(d, f))
    cfg = json.load(open(os.path.join(ROOT, 'config', 'oidc-keycloak.json')))
    cfg['webapp'] = ''
    cfg['eventLog'] = f'runs/{name}/events.jsonl'
    json.dump(cfg, open(os.path.join(d, 'config.json'), 'w'), indent=1)
    for p in (8081, 8082, 5050):
        ae['kill_port'](p)
    time.sleep(1)
    proxy = subprocess.Popen([ae['JAVA'], '-cp', JAR, 'eu.fbk.msclogger.' + 'Standalone' + 'Proxy', f'runs/{name}/config.json'],
                             cwd=ROOT, stdout=open(os.path.join(d, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)
    env = dict(os.environ, HTTP_PROXY='http://127.0.0.1:8082', http_proxy='http://127.0.0.1:8082', NO_PROXY='', no_proxy='',
               OIDC_DISCOVERY=ae['DISCOVERY'], CLIENT_ID='msc-rp', CLIENT_SECRET=setup_realm.ENV['RP_CLIENT_SECRET'])
    py = os.path.join(ROOT, venv, 'bin', 'python')
    client = subprocess.Popen([py, '-c', 'import authlib_client; authlib_client.app.run(host="127.0.0.1", port=5050, threaded=True)'],
                              cwd=os.path.join(ROOT, 'clients'), env=env,
                              stdout=open(os.path.join(d, 'client.out'), 'w'), stderr=subprocess.STDOUT)
    time.sleep(2)
    ok = ae['wait'](5050)
    flow = [ae['DRIVER_PY'], os.path.join(ae['APPS'], 'app_flow.py'), '--start', 'http://localhost:5050/login', '--callback-path', '/cb']
    att = subprocess.run(flow + ['--capture-code'], capture_output=True, text=True)       # attacker: no proxy
    code = next((l.split(': ', 1)[1] for l in att.stdout.splitlines() if l.startswith('captured-code:')), '')
    state = next((l.split(': ', 1)[1] for l in att.stdout.splitlines() if l.startswith('captured-state:')), '')
    open(os.path.join(d, 'attacker.log'), 'w').write(('code and state captured\n' if code and state else 'CAPTURE FAILED\n'))
    setup_realm.events('msc-rp')
    import urllib.parse
    vic = subprocess.run(flow + ['--proxy', 'http://127.0.0.1:8081', '--deliver-callback', urllib.parse.urlencode({'code': code, 'state': state})],
                         capture_output=True, text=True)
    open(os.path.join(d, 'browser.log'), 'w').write(('' if ok else 'CLIENT NOT READY\n') + vic.stdout + vic.stderr[-1500:])
    time.sleep(1)
    json.dump(setup_realm.events('msc-rp'), open(os.path.join(d, 'idp-events.json'), 'w'))
    client.terminate(); proxy.terminate()
    for p in (8081, 8082, 5050):
        ae['kill_port'](p)


runs = []
for version, venv in ae['VERSIONS'].items():
    for k in range(1, REPS + 1):
        name = f'{version}-login-csrf-{k}'
        d = os.path.join(ROOT, 'runs', name)
        if not ('--reuse' in sys.argv and os.path.exists(os.path.join(d, 'idp-events.json'))):
            run(venv, name)
        oc = [l for l in open(os.path.join(d, 'browser.log')).read().splitlines() if l.startswith('outcome:')]
        runs.append(dict(version=version, run=name, outcome=oc[-1] if oc else 'no outcome',
                         attacker=open(os.path.join(d, 'attacker.log')).read().strip(),
                         idp_events=json.load(open(os.path.join(d, 'idp-events.json')))))

out = os.path.join(HERE, 'authlib-csrf-checker.json')
subprocess.run([ae['JAVA'], '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', ae['MODEL']]
               + [os.path.join('runs', r['run'], 'events.jsonl') for r in runs] + ['--json', out],
               check=True, stdout=subprocess.DEVNULL, cwd=ROOT)
codes = {os.path.basename(os.path.dirname(x['run'])): sorted({v['code'] for v in x['violations']}) for x in json.load(open(out))}
for r in runs:
    r['checker'] = codes.get(r['run'], ['NO REPORT'])
    vuln = r['version'].endswith('1.6.5')
    done = 'Login completed' in r['outcome']
    c2t = 'CODE_TO_TOKEN' in r['idp_events']
    r['L1'] = (c2t and done) == vuln and (c2t or done) == vuln
    r['L2'] = ('missing:T4' in r['checker']) == (not vuln)
    r['L3'] = 'constraint:C3' not in r['checker'] and 'constraint:C7' not in r['checker']
json.dump(runs, open(os.path.join(HERE, 'authlib-csrf-report.json'), 'w'), indent=1)
lines = ['# Authlib 1.6.5 (CVE-2025-68158) and 1.6.6: login CSRF as in the advisory', '',
         f'{len(runs)} runs: 2 releases x {REPS}. The attacker\'s login is outside the capture.', '',
         '| Release | Attacker capture | Code-to-token events (IdP log) | Outcome in the victim\'s browser | Deviations reported by MSC Checker |',
         '|---|---|---|---|---|']
for version in ae['VERSIONS']:
    rs = [r for r in runs if r['version'] == version]

    def col(f):
        return ' / '.join(sorted({f(r) for r in rs}))
    lines.append(f"| {version} | {col(lambda r: r['attacker'])} | {col(lambda r: ', '.join(r['idp_events']) or 'none')} | "
                 f"{col(lambda r: r['outcome'][9:80])} | {col(lambda r: ', '.join(r['checker']) or 'none')} |")
lines += ['', '| Prediction fixed before the runs | Runs in agreement / runs |', '|---|---|',
          f"| L1: code-to-token event and completed login in the victim's browser exactly with 1.6.5 | {sum(r['L1'] for r in runs)}/{len(runs)} |",
          f"| L2: T4 reported missing exactly with 1.6.6 | {sum(r['L2'] for r in runs)}/{len(runs)} |",
          f"| L3: neither C3 nor C7 reported | {sum(r['L3'] for r in runs)}/{len(runs)} |"]
open(os.path.join(HERE, 'authlib-csrf-results.md'), 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
