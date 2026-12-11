"""Unseen CVE 5: Mattermost 11.0.3 (CVE-2025-12419, GHSA-3x39-62h4-f8j6) and 11.0.4 (fixed), unchanged enterprise images
without a licence file, OIDC provider Keycloak (clients/mattermost: start.sh, setup_keycloak.py, mattermost_flow.py,
NOTES.md). Mattermost's HTTP client (Go) does not proxy 'localhost': a socat container holding the network namespace
forwards the container's localhost:8080 to a switchable target (backchannel.sh): Keycloak directly for the steps outside
the capture, the Logger's back-channel listener (8082) during the capture.
Scenarios: conforming (mm-carol logs in); attack: outside the capture (no Logger, back channel direct) the attacker gives
its own account the IdP-asserted email 'victim@mm.test:email_to_sso:z' (switch to SSO as mm-att-a, SSO login, switch
back to email); captured: email->SSO switch with that email, Keycloak login as mm-att-b, and the callback with
state.email -> victim@mm.test and cookie MMOAUTH -> 'z:email_to_sso:' + C. Outcome from the admin API (victim's
account bound to mm-att-b's subject) and the Keycloak event log.
Prediction (recorded before the runs, see PREDICTION): C3 violated by the attack in both releases (the callback state
differs from the one of the authorization request); only 11.0.3 goes on to the token request: C7 (absentIfViolated
after C3) violated on 11.0.3 only. Requirement C7. Model: reference-oidc-code-confidential (as Airflow).
The Logger ports 8081/8082 are not killed: a run aborts if anything else listens on them.
Usage: MSC_PROFILE=v2 python3 evaluation/mattermost_eval.py [--smoke] [--reuse]"""
import datetime, json, os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import runner as R
RELEASES = ['11.0.3', '11.0.4']
SLUG, CID, PORT = 'mattermost-keycloak', 'msc-unseen-mattermost', 5200
REDIRECTS = ['http://localhost:5200/signup/openid/complete']
MM = os.path.join(R.ROOT, 'clients', 'mattermost'); FLOW = os.path.join(MM, 'mattermost_flow.py')
BASE = f'http://localhost:{PORT}'; DIRECT, LOGGER = 'host.docker.internal:8080', 'host.docker.internal:8082'
REQ = 'C7'
SFX = '' if R.PROFILE == 'v1' else '-' + R.PROFILE
RESULTS = os.path.join(R.HERE, f'{SLUG}-results{SFX}.md')
PREDICTION = f"""## Prediction (recorded {{when}}, before the runs)
- attack, both releases: the callback carries a `state` different from the one of the authorization request
  (state.email changed) -> C3 violated in 11.0.3 and 11.0.4.
- only 11.0.3 accepts the callback and sends the token request -> {REQ} (absentIfViolated, T4 after C3) violated on
  11.0.3 only; 11.0.4 rejects the callback (400, no code-to-token at Keycloak).
- requirement: {REQ}; expected affected 5/5, fixed 0/5. Conforming runs: the authorization request has no nonce
  (strict field T1.nonce may be flagged).
"""

def listening(port):
    return subprocess.run(['lsof', '-ti', f'tcp:{port}', '-sTCP:LISTEN'], capture_output=True, text=True).stdout.split()

def flow(scenario, proxy):
    env = dict(os.environ, **({'UA_PROXY': 'http://127.0.0.1:8081'} if proxy else {}))
    if not proxy: env.pop('UA_PROXY', None)
    return subprocess.run([R.DRIVER_PY, FLOW, BASE, scenario], capture_output=True, text=True, timeout=600, env=env)

def run(name, rel, scenario):
    d = os.path.join(R.ROOT, R.RUNS, name); os.makedirs(d, exist_ok=True)
    for f in ('events.jsonl', 'idp-events.json', 'browser.log'):
        if os.path.exists(os.path.join(d, f)): os.remove(os.path.join(d, f))
    for p in (8081, 8082):
        if listening(p): sys.exit(f'port {p} in use by pid {listening(p)}: not touched, aborting')
    cfg = R.logger_config(name, PORT, '/oauth/openid/login', ['/signup/openid/complete'])
    cfg['endpoints'].append({'actor': 'Client', 'host': f'localhost:{PORT}', 'path': '/api/v4/users/login/switch', 'methods': ['POST']})
    json.dump(cfg, open(os.path.join(d, 'config.json'), 'w'), indent=1)
    # outside the capture: fresh instance, setup and (attack) the attacker's preparation, back channel direct to Keycloak
    st = subprocess.run([os.path.join(MM, 'start.sh'), rel, str(PORT), DIRECT], capture_output=True, text=True)
    log = st.stdout
    log += flow('setup', False).stdout
    if scenario == 'attack':
        log += flow('prep', False).stdout
    # the capture
    proxy = subprocess.Popen([R.JAVA, '-cp', R.JAR, 'eu.fbk.msclogger.StandaloneProxy', f'{R.RUNS}/{name}/config.json'], cwd=R.ROOT,
                             stdout=open(os.path.join(d, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)
    time.sleep(2)
    subprocess.run([os.path.join(MM, 'backchannel.sh'), str(PORT), LOGGER], capture_output=True)
    R.setup_realm.events(CID)
    out = flow('conforming' if scenario == 'conforming' else 'capture', True)
    log += out.stdout + out.stderr[-1500:]
    open(os.path.join(d, 'browser.log'), 'w').write(log)
    time.sleep(1)
    json.dump(R.setup_realm.events(CID), open(os.path.join(d, 'idp-events.json'), 'w'))
    proxy.terminate(); proxy.wait(10)
    subprocess.run([os.path.join(MM, 'stop.sh'), str(PORT)], capture_output=True)

if __name__ == '__main__':
    R.check_frozen(); R.ensure_client(CID, REDIRECTS)
    subprocess.run([sys.executable, os.path.join(MM, 'setup_keycloak.py')], check=True, capture_output=True)
    if not os.path.exists(RESULTS) or 'Prediction' not in open(RESULTS).read():
        open(RESULTS, 'w').write(f'# {SLUG}\n\n' + PREDICTION.format(when=datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M UTC')))
    pred = open(RESULTS).read().split('\n', 2)[2]
    reps = 1 if '--smoke' in sys.argv else R.REPS
    for rel in RELEASES:
        for sc in ('conforming', 'attack'):
            for k in range(1, reps + 1):
                n = f'{SLUG}-{rel}-{sc}-{k}'
                if '--reuse' in sys.argv and os.path.exists(os.path.join(R.ROOT, R.RUNS, n, 'idp-events.json')): continue
                print(f'run {n} {time.strftime("%H:%M:%S")}', flush=True); run(n, rel, sc)
    strict, relaxed = R.models(SLUG, REDIRECTS)
    R.summarize(SLUG, RELEASES, ['conforming', 'attack'], strict, relaxed, REQ)
    body = open(RESULTS).read().split('\n', 2)[2]
    open(RESULTS, 'w').write(f'# {SLUG}\n\n' + pred.rstrip() + '\n\n## Results\n\n' + body)
