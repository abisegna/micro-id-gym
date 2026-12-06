"""Legitimate variants of the login on Keycloak 26, with a Client built on Authlib, checked with the reference model
and MSC Checker unchanged. Every variant is allowed by the standards; none injects a fault. The question is how often
MSC Checker raises an alert on them (false alarms), and of which kind.

For each variant, VARIANTS fixes before the runs: the document that allows it, whether it is inside the profile of the
reference model (confidential Client, client_secret_basic, authorization response in the query string), and the
deviations that the profile predicts. Inside the profile, the prediction is always "none".

Usage: python3 evaluation/variants_eval.py [--reuse] [--only NAME]   (needs Keycloak 26, setup_realm.py, JAVA_HOME)
Writes evaluation/variants-results.md and evaluation/variants-report.json.
"""
import json, os, socket, subprocess, sys, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2')
JAVA = os.path.join(os.environ.get('JAVA_HOME') or subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
JAR = os.path.join(TOOL, 'msc-logger-2.jar')
MODEL = os.path.join(TOOL, 'config', 'reference-oidc-code-confidential.json')
PY = os.path.join(ROOT, '..', 'msc-drawer-conformance-clients', '.venv', 'bin', 'python')
REPS = 5
# name: (allowed by, inside the profile, Client environment, browser options, deviations predicted from the profile)
VARIANTS = {
    'baseline':        ('OIDC Core 3.1', True, {}, [], []),
    'pkce':            ('RFC 7636: code_challenge and code_verifier, confidential Client', True, {'PKCE': '1'}, [], []),
    'extra-params':    ('OIDC Core 3.1.2.1: prompt, max_age, ui_locales, login_hint', True,
                        {'AUTH_PARAMS': json.dumps({'prompt': 'login', 'max_age': '3600', 'ui_locales': 'en', 'login_hint': 'alice'})}, [], []),
    'wrong-password':  ('user mistypes the password, then logs in', True, {}, ['--wrong-password-first'], []),
    'abandoned-login': ('user starts a login, abandons it, and starts again', True, {}, ['--abandon-first'], []),
    'sso-second':      ('second login with the session open at the IdP (OIDC Core 3.1.2.3)', True, {}, ['--twice'], []),
    'consent':         ('consent screen before the authorization response (OIDC Core 3.1.2.4)', True,
                        {'CLIENT_ID': 'msc-rp-consent'}, ['--consent'], []),
    'userinfo':        ('UserInfo request after the login (OIDC Core 5.3)', True, {'AFTER': 'userinfo'}, [], []),
    'refresh':         ('refresh token grant after the login (RFC 6749 6)', True, {'AFTER': 'refresh'}, [], []),
    'logout':          ('RP-initiated logout after the login (OIDC RP-Initiated Logout 1.0)', True, {}, ['--logout'], []),
    'form-post':       ('response_mode=form_post (OAuth 2.0 Form Post Response Mode)', False,
                        {'AUTH_PARAMS': json.dumps({'response_mode': 'form_post'})}, [], None),
    'public-pkce':     ('public Client with PKCE (RFC 6749 2.1, RFC 7636)', False,
                        {'CLIENT_ID': 'msc-rp-public', 'PUBLIC': '1', 'PKCE': '1'}, [], ['field:T4.Authorization', 'malformed:T4']),
}
# form-post: the profile requires code and state in the query string of the redirection (T2) and a GET callback (T3);
# an alert is predicted, but not its items, which depend on how the form page and the POST are labeled.


def stop():
    for pat in ('eu.fbk.msclogger.StandaloneProxy', 'rp/rp.py', 'clients/.*_client.py'):
        subprocess.run(['pkill', '-f', pat])
    time.sleep(1)


def run(name, cenv, opts):
    d = os.path.join(ROOT, 'runs', name)
    os.makedirs(d, exist_ok=True)
    for f in ('events.jsonl', 'client.log'):
        if os.path.exists(os.path.join(d, f)):
            os.remove(os.path.join(d, f))
    cfg = open(os.path.join(ROOT, 'config', 'oidc-keycloak-variants.json')).read()
    cfg = cfg.replace('"webapp": "http://localhost:5000"', '"webapp": ""').replace('"eventLog": "events.jsonl"', f'"eventLog": "runs/{name}/events.jsonl"')
    open(os.path.join(d, 'config.json'), 'w').write(cfg)
    stop()
    if cenv.get('CLIENT_ID') == 'msc-rp-consent':      # so that the consent screen is shown in every run
        subprocess.run([sys.executable, '-I', 'setup_realm.py', '--revoke-consent'], cwd=ROOT, capture_output=True)
    proxy = subprocess.Popen([JAVA, '-cp', JAR, 'eu.fbk.msclogger.StandaloneProxy', f'runs/{name}/config.json'], cwd=ROOT,
                             stdout=open(os.path.join(d, 'proxy.log'), 'w'), stderr=subprocess.STDOUT)
    env = dict(os.environ, CLIENT_LOG=os.path.join(d, 'client.log'), HTTP_PROXY='http://127.0.0.1:8082', **cenv)
    env.pop('NO_PROXY', None); env.pop('no_proxy', None)
    client = subprocess.Popen([PY, 'clients/variant_client.py'], cwd=ROOT, env=env,
                              stdout=open(os.path.join(d, 'client.out'), 'w'), stderr=subprocess.STDOUT)
    for _ in range(15):
        time.sleep(1)
        try:
            urllib.request.urlopen('http://localhost:5050/', timeout=2)
            socket.create_connection(('127.0.0.1', 8081), timeout=2).close(); break
        except Exception:
            pass
    out = subprocess.run([PY, 'variant_flow.py', '--proxy', 'http://127.0.0.1:8081'] + opts, cwd=ROOT, capture_output=True, text=True)
    open(os.path.join(d, 'browser.log'), 'w').write(out.stdout + out.stderr[-2000:])
    time.sleep(1)
    client.terminate(); proxy.terminate(); stop()


REUSE = '--reuse' in sys.argv
if '--smoke' in sys.argv:      # one run of each variant, to test the driver: prints the browser and Client logs, no check
    for name, (basis, inside, cenv, opts, predicted) in VARIANTS.items():
        if '--only' in sys.argv and name not in sys.argv[sys.argv.index('--only') + 1].split(','):
            continue
        run('smoke-' + name, cenv, opts)
        print('==', name); print(open(os.path.join(ROOT, 'runs', 'smoke-' + name, 'browser.log')).read())
        c = os.path.join(ROOT, 'runs', 'smoke-' + name, 'client.log')
        print('-- client:', '; '.join(open(c).read().splitlines()) if os.path.exists(c) else 'no log')
    raise SystemExit(0)
ONLY = sys.argv[sys.argv.index('--only') + 1] if '--only' in sys.argv else None
runs = []
for name, (basis, inside, cenv, opts, predicted) in VARIANTS.items():
    if ONLY and name != ONLY:
        continue
    for k in range(1, REPS + 1):
        r = f'{name}-{k}'
        if not (REUSE and os.path.exists(os.path.join(ROOT, 'runs', r, 'events.jsonl'))):
            run(r, cenv, opts)
        blog = open(os.path.join(ROOT, 'runs', r, 'browser.log')).read()
        clog = os.path.join(ROOT, 'runs', r, 'client.log')
        clog = open(clog).read().splitlines() if os.path.exists(clog) else []
        runs.append(dict(variant=name, run=r, inside=inside, predicted=predicted,
                         logins_completed=blog.count('Login completed'), client_log='; '.join(clog)))

report = os.path.join(HERE, 'variants-checker.json')
subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', MODEL]
               + [os.path.join('runs', r['run'], 'events.jsonl') for r in runs] + ['--json', report],
               check=True, stdout=subprocess.DEVNULL, cwd=ROOT)
codes = {os.path.basename(os.path.dirname(r['run'])): sorted({v['code'] for v in r['violations']}) for r in json.load(open(report))}
for r in runs:
    r['checker'] = codes[r['run']]
if not ONLY:
    json.dump(runs, open(os.path.join(HERE, 'variants-report.json'), 'w'), indent=1)

lines = ['# Legitimate variants of the login on Keycloak 26 (Client built on Authlib)', '',
         f'{len(VARIANTS)} variants, {REPS} runs each. MSC Checker, reference model, and Endpoint List as revised after the first evaluation '
         '(../msc-drawer-checker-revision); the results with MSC Checker frozen are in variants-results-frozen.md.', '',
         '| Variant | Allowed by | In the profile | Logins completed | Deviations reported by MSC Checker | Runs without alert |', '|---|---|---|---|---|---|']
for name, (basis, inside, *_ ) in VARIANTS.items():
    rs = [r for r in runs if r['variant'] == name]
    if not rs:
        continue
    devs = sorted({', '.join(r['checker']) or 'none' for r in rs})
    lines.append(f"| {name} | {basis} | {'yes' if inside else 'no'} | {sorted({r['logins_completed'] for r in rs})} | {' / '.join(devs)} | {sum(not r['checker'] for r in rs)}/{len(rs)} |")
ins = [r for r in runs if r['inside']]
out = [r for r in runs if not r['inside']]
lines += ['', f"Inside the profile: {sum(not r['checker'] for r in ins)}/{len(ins)} runs without alert "
          f"({len({r['variant'] for r in ins if r['checker']})} of {len({r['variant'] for r in ins})} variants raise an alert).",
          f"Outside the profile: alert in {sum(bool(r['checker']) for r in out)}/{len(out)} runs; reported deviations equal to the predicted ones in "
          f"{sum(r['checker'] == sorted(r['predicted']) for r in out if r['predicted'] is not None)}/{sum(r['predicted'] is not None for r in out)} runs with a prediction."]
if not ONLY:
    open(os.path.join(HERE, 'variants-results.md'), 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
