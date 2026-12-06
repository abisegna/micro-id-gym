"""Mutation operators applied to the messages on the wire, on Keycloak 26 with the test Client, instead of to the
recorded traces (../msc-drawer-conformance-keycloak/evaluation/mutate.py). The message that MSC Logger captures is the
changed one, and the parties react to it: for instance, the IdP rejects a token request whose code was changed.

OPERATORS fixes before the runs, for each operator, the deviations that the operator itself causes and that MSC Checker
must report (primary deviations). The reactions of the parties add other deviations, which are recorded but not
predicted. Four operators of mutate.py, the swaps of two consecutive messages, have no equivalent on the wire: a party
cannot send a message before receiving the one that causes it. swap-T5-id_token is new: the ID Token of the previous
login replaces that of the token response; it is checked with the model that has the constraint C8.

Usage: python3 evaluation/wire_eval.py [--reuse] [--smoke [--only OP,...]]    (needs Keycloak 26, mitmdump, JAVA_HOME)
Writes evaluation/wire-results.md and evaluation/wire-report.json.
"""
import json, os, socket, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
KC = os.path.join(ROOT, '..', 'msc-drawer-conformance-keycloak')
TOOL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2')
JAVA = os.path.join(os.environ.get('JAVA_HOME') or subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
JAR = os.path.join(TOOL, 'msc-logger-2.jar')
MODEL = os.path.join(TOOL, 'config', 'reference-oidc-code-confidential.json')
MODEL_C8 = os.path.join(TOOL, 'config', 'reference-oidc-code-confidential-nonce.json')
PY = os.path.join(ROOT, '..', 'msc-drawer-conformance-clients', '.venv', 'bin', 'python')
REPS = 5
# operator: (where it is applied, primary deviations, environment of the test Client)
OPERATORS = {
    'none':                    ('-', [], {}),
    'delete-T1':               ('browser driver', ['missing:T1'], {}),
    'delete-T2':               ('response of the IdP', ['missing:T2'], {}),
    'delete-T3':               ('browser driver', ['missing:T3'], {}),
    'delete-T4':               ('request of the Client', ['missing:T4'], {}),
    'delete-T5':               ('response of the IdP', ['missing:T5'], {}),
    'replay-T3':               ('browser driver', ['unexpected:duplicate:Callback'], {}),
    'replay-T4':               ('request of the Client', ['unexpected:duplicate:TokenRequest'], {}),
    'insert-error':            ('request of the Client', ['unexpected:Error'], {}),
    'insert-anomalous':        ('request of the Client', ['unexpected:anomalous'], {}),
    'tamper-T3-state':         ('browser driver', ['constraint:C3', 'constraint:C7'], {'CHECK_STATE': '0'}),
    'tamper-T2-state':         ('response of the IdP', ['constraint:C2'], {}),
    'tamper-T1-redirect':      ('browser driver', ['constraint:C1'], {}),
    'tamper-T4-redirect':      ('request of the Client', ['constraint:C6'], {}),
    'tamper-T3-code':          ('browser driver', ['constraint:C4'], {}),
    'tamper-T4-code':          ('request of the Client', ['constraint:C5'], {}),
    'tamper-T1-response_type': ('browser driver', ['value:T1.response_type'], {}),
    'tamper-T5-token_type':    ('response of the IdP', ['value:T5.token_type'], {}),
    'tamper-T5-cache':         ('response of the IdP', ['value:T5.Cache-Control'], {}),
    'drop-T5-pragma':          ('response of the IdP', ['field:T5.Pragma'], {}),
    'drop-T1-state':           ('browser driver', ['field:T1.state'], {}),
    'drop-T4-authorization':   ('request of the Client', ['field:T4.Authorization'], {}),
    'drop-T5-id_token':        ('response of the IdP', ['field:T5.id_token'], {}),
    'move-T4-code-query':      ('request of the Client', ['location:T4.code'], {}),
    'swap-T5-id_token':        ('response of the IdP', ['constraint:C8'], {}),
}
PORTS = (8081, 8082, 8090, 9092, 5050)


def stop():
    for pat in ('eu.fbk.msclogger.StandaloneProxy', 'rp/rp.py', 'clients/.*_client.py', 'wire_addon.py'):
        subprocess.run(['pkill', '-f', pat])
    time.sleep(1)


def run(name, op, cenv):
    d = os.path.join(ROOT, 'runs', name)
    os.makedirs(d, exist_ok=True)
    for f in ('events.jsonl', 'token.log'):
        if os.path.exists(os.path.join(d, f)):
            os.remove(os.path.join(d, f))
    cfg = open(os.path.join(KC, 'config', 'oidc-keycloak.json')).read()
    cfg = (cfg.replace('"webapp": "http://localhost:5000"', '"webapp": ""').replace('"eventLog": "events.jsonl"', f'"eventLog": "runs/{name}/events.jsonl"')
              .replace('localhost:8080', 'localhost:8090'))
    open(os.path.join(d, 'config.json'), 'w').write(cfg)
    stop()
    procs = [subprocess.Popen(['mitmdump', '-q', '--set', 'keep_host_header=true', '--mode', 'reverse:http://localhost:8080@8090',
                               '--mode', 'upstream:http://127.0.0.1:8082@9092', '-s', 'wire_addon.py'], cwd=ROOT,
                              env=dict(os.environ, MUT=op, STASH=os.path.join(ROOT, 'runs', '.stash')),
                              stdout=open(os.path.join(d, 'mitm.log'), 'w'), stderr=subprocess.STDOUT),
             subprocess.Popen([JAVA, '-cp', JAR, 'eu.fbk.msclogger.StandaloneProxy', f'runs/{name}/config.json'], cwd=ROOT,
                              stdout=open(os.path.join(d, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)]
    env = dict(os.environ, ISSUER='http://localhost:8090/realms/msc-study', TOKEN_LOG=os.path.join(d, 'token.log'),
               HTTP_PROXY='http://127.0.0.1:9092', **cenv)
    procs.append(subprocess.Popen(['python3', '-I', os.path.join(KC, 'rp', 'rp.py')], cwd=ROOT, env=env,
                                  stdout=open(os.path.join(d, 'rp.log'), 'w'), stderr=subprocess.STDOUT))
    for _ in range(20):
        time.sleep(1)
        try:
            for p in PORTS:
                socket.create_connection(('127.0.0.1', p), timeout=2).close()
            break
        except OSError:
            pass
    out = subprocess.run([PY, 'wire_flow.py', '--proxy', 'http://127.0.0.1:8081', '--mut', op], cwd=ROOT, capture_output=True, text=True)
    open(os.path.join(d, 'browser.log'), 'w').write(out.stdout + out.stderr[-2000:])
    time.sleep(1)
    for p in procs:
        p.terminate()
    stop()


ONLY = sys.argv[sys.argv.index('--only') + 1].split(',') if '--only' in sys.argv else None
if '--smoke' in sys.argv:      # one run of each operator, to test the set-up: prints the browser and Client logs, no check
    for op, (where, primary, cenv) in OPERATORS.items():
        if ONLY and op not in ONLY:
            continue
        run('smoke-' + op, op, cenv)
        t = os.path.join(ROOT, 'runs', 'smoke-' + op, 'token.log')
        print('==', op); print(open(os.path.join(ROOT, 'runs', 'smoke-' + op, 'browser.log')).read().rstrip())
        print('-- Client:', '; '.join(open(t).read().splitlines()) if os.path.exists(t) else 'no token request')
    raise SystemExit(0)

REUSE = '--reuse' in sys.argv
runs = []
for op, (where, primary, cenv) in OPERATORS.items():
    for k in range(1, REPS + 1):
        r = f'{op}-{k}'
        if not (REUSE and os.path.exists(os.path.join(ROOT, 'runs', r, 'browser.log'))):
            if op == 'swap-T5-id_token' and k == 1:      # a login whose ID Token the next run receives
                run('swap-T5-id_token-0', 'none', {})
            run(r, op, cenv)
        if not os.path.exists(os.path.join(ROOT, 'runs', r, 'events.jsonl')):
            open(os.path.join(ROOT, 'runs', r, 'events.jsonl'), 'w').close()
        t = os.path.join(ROOT, 'runs', r, 'token.log')
        runs.append(dict(operator=op, run=r, where=where, primary=sorted(primary),
                         client_log='; '.join(open(t).read().splitlines()) if os.path.exists(t) else ''))


def check(model, rs, out):
    if not rs:
        return {}
    subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', model]
                   + [os.path.join('runs', r['run'], 'events.jsonl') for r in rs] + ['--json', out],
                   check=True, stdout=subprocess.DEVNULL, cwd=ROOT)
    return {os.path.basename(os.path.dirname(r['run'])): sorted({v['code'] for v in r['violations']}) for r in json.load(open(out))}


codes = check(MODEL, [r for r in runs if r['operator'] != 'swap-T5-id_token'], os.path.join(HERE, 'wire-checker.json'))
codes.update(check(MODEL_C8, [r for r in runs if r['operator'] == 'swap-T5-id_token'], os.path.join(HERE, 'wire-checker-c8.json')))
for r in runs:
    r['checker'] = codes[r['run']]
    r['primary_reported'] = set(r['primary']) <= set(r['checker']) and (bool(r['primary']) or not r['checker'])
    r['consequences'] = sorted(set(r['checker']) - set(r['primary']))
json.dump(runs, open(os.path.join(HERE, 'wire-report.json'), 'w'), indent=1)

mut = [r for r in runs if r['operator'] != 'none']
base = [r for r in runs if r['operator'] == 'none']
lines = ['# Mutation operators applied on the wire (Keycloak 26, test Client)', '',
         f'{len(OPERATORS) - 1} operators and the unchanged login, {REPS} runs each. Reference model and MSC Checker unchanged '
         '(swap-T5-id_token: model with C8).', '',
         '| Operator | Applied to | Primary deviations | Runs that report them | Further deviations reported (reactions of the parties) |', '|---|---|---|---|---|']
for op, (where, primary, _) in OPERATORS.items():
    rs = [r for r in runs if r['operator'] == op]
    cons = sorted({', '.join(r['consequences']) or '-' for r in rs})
    lines.append(f"| {op} | {where} | {', '.join(sorted(primary)) or 'none'} | {sum(r['primary_reported'] for r in rs)}/{len(rs)} | {' / '.join(cons)} |")
lines += ['', f"Unchanged logins through the same chain of proxies without alert: {sum(not r['checker'] for r in base)}/{len(base)}.",
          f"Mutated runs in which MSC Checker reports all the primary deviations: {sum(r['primary_reported'] for r in mut)}/{len(mut)} "
          f"({len({r['operator'] for r in mut if r['primary_reported']})} of {len({r['operator'] for r in mut})} operators in at least one run, "
          f"{len({r['operator'] for r in mut} - {r['operator'] for r in mut if not r['primary_reported']})} in all runs)."]
open(os.path.join(HERE, 'wire-results.md'), 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
