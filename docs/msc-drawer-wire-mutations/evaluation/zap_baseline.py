"""The same logins as wire_eval.py, observed by the passive scanner of OWASP ZAP instead of MSC Logger and MSC Checker.

ZAP takes the place of MSC Logger: the browser driver and the test Client use it as their proxy, so it sees the browser
traffic and the server-to-server messages. No active scan is run. For each operator, one login; for the unchanged
login, five. An alert is attributed to an operator when its type (name of the alert and path of the URL) does not occur
in any of the unchanged logins.

Fixed before the runs: the passive scan rules of ZAP inspect one message at a time and know no model of the flow, so we
expect no alert attributed to any operator.

Usage: python3 evaluation/zap_baseline.py     (needs ZAP in /Applications, Keycloak 26, mitmdump)
Writes evaluation/zap-baseline.md and evaluation/zap-baseline.json.
"""
import json, os, socket, subprocess, sys, time, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
KC = os.path.join(ROOT, '..', 'msc-drawer-conformance-keycloak')
PY = os.path.join(ROOT, '..', 'msc-drawer-conformance-clients', '.venv', 'bin', 'python')
ZAP = '/Applications/OWASP ZAP.app/Contents/Java/zap.sh'
ZPORT = 8095
sys.argv = sys.argv[:1] + ['--reuse']
OPERATORS = {}
exec(open(os.path.join(HERE, 'wire_eval.py')).read().split('PORTS = ')[0].split('REPS = 5')[1])   # the table of operators


def api(path, **params):
    url = f'http://127.0.0.1:{ZPORT}/JSON/{path}/?' + urllib.parse.urlencode(params)
    return json.load(urllib.request.build_opener(urllib.request.ProxyHandler({})).open(url, timeout=30))


def stop():
    for pat in ('rp/rp.py', 'wire_addon.py'):
        subprocess.run(['pkill', '-f', pat])
    time.sleep(1)


def login(op, cenv):
    stop()
    api('core/action/newSession', overwrite='true')
    procs = [subprocess.Popen(['mitmdump', '-q', '--set', 'keep_host_header=true', '--mode', 'reverse:http://localhost:8080@8090',
                               '--mode', f'upstream:http://127.0.0.1:{ZPORT}@9092', '-s', 'wire_addon.py'], cwd=ROOT,
                              env=dict(os.environ, MUT=op, STASH=os.path.join(ROOT, 'runs', '.stash'), LOGGER_PORT=str(ZPORT)),
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)]
    env = dict(os.environ, ISSUER='http://localhost:8090/realms/msc-study', HTTP_PROXY='http://127.0.0.1:9092', **cenv)
    procs.append(subprocess.Popen(['python3', '-I', os.path.join(KC, 'rp', 'rp.py')], cwd=ROOT, env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    for _ in range(20):
        time.sleep(1)
        try:
            for p in (8090, 9092, 5050):
                socket.create_connection(('127.0.0.1', p), timeout=2).close()
            break
        except OSError:
            pass
    out = subprocess.run([PY, 'wire_flow.py', '--proxy', f'http://127.0.0.1:{ZPORT}', '--mut', op], cwd=ROOT, capture_output=True, text=True).stdout
    for _ in range(30):
        time.sleep(1)
        if api('pscan/view/recordsToScan')['recordsToScan'] == '0':
            break
    alerts = api('core/view/alerts', start='0', count='500')['alerts']
    messages = int(api('core/view/numberOfMessages')['numberOfMessages'])
    for p in procs:
        p.terminate()
    stop()
    return dict(operator=op, messages=messages, completed='Login completed' in out,
                alerts=sorted({(a['alert'], a['risk'], urllib.parse.urlparse(a['url']).path) for a in alerts}))


zap = subprocess.Popen([ZAP, '-daemon', '-port', str(ZPORT), '-config', 'api.disablekey=true', '-dir', os.path.join(ROOT, 'runs', '.zap-home')],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(120):
        time.sleep(2)
        try:
            version = api('core/view/version')['version']; break
        except Exception:
            pass
    rules = api('pscan/view/scanners')['scanners']
    results = [login('none', {}) for _ in range(5)]
    baseline = set().union(*[set(map(tuple, r['alerts'])) for r in results])
    for op, (where, primary, cenv) in OPERATORS.items():
        if op == 'none':
            continue
        if op == 'swap-T5-id_token':
            login('none', {})
        r = login(op, cenv)
        r['attributed'] = sorted(set(map(tuple, r['alerts'])) - baseline)
        results.append(r)
finally:
    zap.terminate()
json.dump(dict(zap=version, passive_rules=len(rules), runs=results), open(os.path.join(HERE, 'zap-baseline.json'), 'w'), indent=1)
mut = [r for r in results if r['operator'] != 'none']
lines = [f'# Passive scanner of OWASP ZAP {version} on the logins of wire_eval.py', '',
         f'{len(rules)} passive scan rules enabled, no active scan. Alert types (name, path) in the five unchanged logins: {len(baseline)}.', '',
         '| Alert in the unchanged logins | Risk | Path |', '|---|---|---|']
lines += [f'| {a} | {risk} | {path} |' for a, risk, path in sorted(baseline)]
lines += ['', '| Operator | Messages seen by ZAP | Alert types | Alert types not raised by the unchanged logins |', '|---|---|---|---|']
for r in mut:
    lines.append(f"| {r['operator']} | {r['messages']} | {len(r['alerts'])} | {'; '.join(f'{a} ({p})' for a, _, p in r['attributed']) or 'none'} |")
lines += ['', f"Operators with at least one alert not raised by the unchanged logins: {sum(bool(r['attributed']) for r in mut)}/{len(mut)}."]
open(os.path.join(HERE, 'zap-baseline.md'), 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
