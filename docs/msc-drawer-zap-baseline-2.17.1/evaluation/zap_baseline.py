"""The same logins as wire_eval.py, observed by the passive scanner of OWASP ZAP instead of MSC Logger and MSC Checker.

ZAP takes the place of MSC Logger: the browser driver and the test Client use it as their proxy, so it sees the browser
traffic and the server-to-server messages. No active scan is run. For each operator, one login; for the unchanged
login, five. An alert is attributed to an operator when its type (name of the alert and path of the URL) does not occur
in any of the unchanged logins.

Fixed before the runs: the passive scan rules of ZAP inspect one message at a time and know no model of the flow, so we
expect no alert attributed to any operator.

Usage: python3 evaluation/zap_baseline.py [--smoke]   (needs Docker, Keycloak 26, mitmdump)
Writes evaluation/zap-baseline.md and evaluation/zap-baseline.json.

Copy of ../../msc-drawer-wire-mutations/evaluation/zap_baseline.py (the ZAP 2.11.1 run) for ZAP 2.17.1. The differences
(see ../README.md and evaluation/diff-from-2.11.1.patch) are only: ZAP runs from the official image zaproxy/zap-stable,
pinned by digest, in a container whose network namespace forwards localhost:5050, :8080 and :8090 to the host (where the
test Client, Keycloak and mitmproxy listen), with its API port published on 127.0.0.1:8095; ZAP is started with -silent
(no update check, no add-on download, so the add-ons are those of the image); the operator table, the addon and the
browser driver are read from ../msc-drawer-wire-mutations; outputs and the stash file are in this folder. --smoke runs one
unchanged login and prints only whether it completed and how many messages ZAP saw (no alerts), to test the set-up.
"""
import json, os, socket, subprocess, sys, time, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
WIRE = os.path.join(ROOT, '..', 'msc-drawer-wire-mutations')
KC = os.path.join(ROOT, '..', 'msc-drawer-conformance-keycloak')
PY = os.path.join(ROOT, '..', 'msc-drawer-conformance-clients', '.venv', 'bin', 'python')
IMAGE = 'zaproxy/zap-stable@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c'   # tag 2.17.1
SOCAT = 'alpine/socat:1.8.0.3'
FORWARD = (5050, 8080, 8090)   # ports on localhost that ZAP must reach on the host
ZPORT = 8095
SMOKE = '--smoke' in sys.argv
sys.argv = sys.argv[:1] + ['--reuse']
OPERATORS = {}
exec(open(os.path.join(WIRE, 'evaluation', 'wire_eval.py')).read().split('PORTS = ')[0].split('REPS = 5')[1])   # the table of operators


class Zap:
    """ZAP in a container, with the network namespace of a container that forwards the ports of FORWARD to the host."""
    NAMES = ['zap-app'] + [f'zap-fw-{p}' for p in FORWARD]

    def __init__(self):
        self.terminate()
        first = FORWARD[0]
        for p in FORWARD:
            net = ['-p', f'127.0.0.1:{ZPORT}:{ZPORT}'] if p == first else ['--network', f'container:zap-fw-{first}']
            subprocess.run(['docker', 'run', '-d', '--name', f'zap-fw-{p}', *net, SOCAT, f'TCP-LISTEN:{p},fork,reuseaddr,bind=127.0.0.1',
                            f'TCP:host.docker.internal:{p}'], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(['docker', 'run', '-d', '--name', 'zap-app', '--network', f'container:zap-fw-{first}', IMAGE,
                        'zap.sh', '-daemon', '-silent', '-host', '0.0.0.0', '-port', str(ZPORT), '-config', 'api.disablekey=true',
                        '-config', 'api.addrs.addr.name=.*', '-config', 'api.addrs.addr.regex=true'], check=True, stdout=subprocess.DEVNULL)

    def terminate(self):
        subprocess.run(['docker', 'rm', '-f', *self.NAMES], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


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
                               '--mode', f'upstream:http://127.0.0.1:{ZPORT}@9092', '-s', 'wire_addon.py'], cwd=WIRE,
                              env=dict(os.environ, MUT=op, STASH=os.path.join(ROOT, 'runs', '.stash'), LOGGER_PORT=str(ZPORT)),
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)]
    env = dict(os.environ, ISSUER='http://localhost:8090/realms/msc-study', HTTP_PROXY='http://127.0.0.1:9092', **cenv)
    procs.append(subprocess.Popen(['python3', '-I', os.path.join(KC, 'rp', 'rp.py')], cwd=WIRE, env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    for _ in range(20):
        time.sleep(1)
        try:
            for p in (8090, 9092, 5050):
                socket.create_connection(('127.0.0.1', p), timeout=2).close()
            break
        except OSError:
            pass
    out = subprocess.run([PY, 'wire_flow.py', '--proxy', f'http://127.0.0.1:{ZPORT}', '--mut', op], cwd=WIRE, capture_output=True, text=True).stdout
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


zap = Zap()
try:
    for _ in range(120):
        time.sleep(2)
        try:
            version = api('core/view/version')['version']; break
        except Exception:
            pass
    rules = api('pscan/view/scanners')['scanners']
    addons = sorted((a['id'], a['version']) for a in api('autoupdate/view/installedAddons')['installedAddons'])
    if SMOKE:                  # one unchanged login, to test the set-up: no alerts printed
        r = login('none', {})
        print(f"ZAP {version}; passive rules {len(rules)}; login completed: {r['completed']}; messages seen by ZAP {r['messages']}")
        raise SystemExit(0)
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
json.dump(dict(zap=version, image=IMAGE, passive_rules=len(rules),
               passive_rules_enabled=sum(s.get('enabled') == 'true' for s in rules), addons=addons, runs=results),open(os.path.join(HERE, 'zap-baseline.json'), 'w'), indent=1)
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
