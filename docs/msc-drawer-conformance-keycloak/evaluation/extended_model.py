"""Extended model: PKCE (S256), the iss of the authorization response, and the claims of the ID Token.

The profile of the evaluation (C1-C7) does not require PKCE, does not check the iss parameter of the authorization
response (RFC 9207), and does not look inside the ID Token. The extended model
(frontend/msc-logger-2/config/reference-oidc-code-confidential-extended.json) adds them: T1 requires code_challenge and
code_challenge_method = S256, T2 requires iss, T4 requires code_verifier, T5 requires the claims iss, sub, aud, exp,
and iat of the ID Token, and five constraints are added to C1-C8:
  C10  T2.iss is the issuer of the IdP                                  (RFC 9207, Section 2.4)
  C11  T5.id_token.iss is the issuer of the IdP                         (OIDC Core, 3.1.3.7, step 2)
  C12  T5.id_token.aud = T1.client_id                                   (OIDC Core, 3.1.3.7, step 3)
  C13  the ID Token has not expired when it is received                 (OIDC Core, 3.1.3.7, step 9)
  C14  BASE64URL(SHA256(T4.code_verifier)) = T1.code_challenge          (RFC 7636, Section 4.6)
The logger records the claims of the ID Token and the S256 value of the verifier before it redacts the token and the
verifier; MSC Checker itself is unchanged.

Live scenarios on Keycloak 26.4.0 with the test Client, five runs each (outcome: the token log of the test Client,
one line per token request with its HTTP status, independent of the logger):
  L1 pkce          the test Client uses PKCE with S256
  L2 no-pkce       the test Client does not use PKCE (Keycloak does not require it for this Client)
  L3 wrong-verifier the token request carries a verifier other than the one of the code_challenge
Derived traces (Phase 4 only): from each run of L1, one trace per change below.
  D1 iss          T2.iss replaced with another issuer (as in a mix-up attack)
  D2 idt-iss      T5.id_token.iss replaced with another issuer
  D3 idt-aud      T5.id_token.aud replaced with another client
  D4 idt-expired  T5.id_token.expired set to true
  D5 challenge    T1.code_challenge replaced with that of the next run of L1

Predictions, fixed before any run (base = the model of the evaluation, C1-C7; ext = the extended model):
  E1  L1: the token request succeeds (HTTP 200) and ext reports no deviation, in 5 of 5 runs.
  E2  L2: the token request succeeds and ext reports exactly field:T1.code_challenge,
      field:T1.code_challenge_method, and field:T4.code_verifier; base reports no deviation on L1 and L2.
  E3  L3: the IdP rejects the token request (HTTP 400); base reports missing:T5, and ext reports the items of base
      plus constraint:C14, and no other item.
  E4  D1-D5: ext reports exactly the constraint targeted by the change (C10, C11, C12, C13, C14), in 5 of 5 traces each.

Usage: python3 evaluation/extended_model.py [--no-record]
Writes evaluation/extended-model.json and evaluation/extended-model.md; traces in evaluation/traces/extended-model/.
"""
import copy, hashlib, json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2')
JAVA = os.path.join(os.environ.get('JAVA_HOME', '/usr'), 'bin', 'java')
N = 5
LIVE = {'pkce': 'PKCE=s256', 'no-pkce': 'PKCE=none', 'wrong-verifier': 'PKCE=wrong'}
DERIVED = {'iss': 'constraint:C10', 'idt-iss': 'constraint:C11', 'idt-aud': 'constraint:C12',
           'idt-expired': 'constraint:C13', 'challenge': 'constraint:C14'}
BASE_MODEL = 'reference-oidc-code-confidential.json'
EXT_MODEL = 'reference-oidc-code-confidential-extended.json'
OUT = os.path.join(HERE, 'traces', 'extended-model')
os.makedirs(OUT, exist_ok=True)


def run_dir(kind, i):
    return os.path.join(ROOT, 'runs', f'ext-{kind}-{i:02d}')


if '--no-record' not in sys.argv:
    for kind, env in LIVE.items():
        for i in range(1, N + 1):
            subprocess.run(['./run_scenario.sh', f'ext-{kind}-{i:02d}', env, ''], cwd=ROOT, check=True,
                           stdout=subprocess.DEVNULL, env=dict(os.environ, CONFIG='config/oidc-keycloak-pkce.json'))


def load(path):
    return [json.loads(l) for l in open(path) if l.strip()]


def first(run, label, key=None):
    return next(e for e in run if e['label'] == label and (key is None or key in e['metadata']))


def outcome(kind, i):
    p = os.path.join(run_dir(kind, i), 'token.log')
    return [l.split()[-1] for l in open(p)] if os.path.exists(p) else []


def check(model, paths):
    rep = os.path.join(HERE, 'extended-model-checker.json')
    subprocess.run([JAVA, '-cp', os.path.join(TOOL, 'msc-logger-2.jar'), 'eu.fbk.msclogger.conformance.Checker',
                    os.path.join(TOOL, 'config', model)] + paths + ['--json', rep],
                   check=True, cwd=ROOT, stdout=subprocess.DEVNULL)
    out = {r['run']: sorted({v['code'] for v in r['violations']}) for r in json.load(open(rep))}
    os.remove(rep)
    return out


live_paths = {(k, i): os.path.relpath(os.path.join(run_dir(k, i), 'events.jsonl'), ROOT) for k in LIVE for i in range(1, N + 1)}
pk = [load(os.path.join(ROOT, live_paths[('pkce', i)])) for i in range(1, N + 1)]
derived = {}
for i, base in enumerate(pk):
    for kind in DERIVED:
        run = copy.deepcopy(base)
        if kind == 'iss':
            first(run, 'AuthResponse', 'code')['metadata']['iss']['value'] = 'https://idp.attacker.example'
        elif kind == 'idt-iss':
            first(run, 'TokenResponse')['metadata']['id_token.iss']['value'] = 'https://idp.attacker.example'
        elif kind == 'idt-aud':
            first(run, 'TokenResponse')['metadata']['id_token.aud']['value'] = 'another-client'
        elif kind == 'idt-expired':
            first(run, 'TokenResponse')['metadata']['id_token.expired']['value'] = 'true'
        elif kind == 'challenge':
            other = first(pk[(i + 1) % N], 'AuthRequest')['metadata']['code_challenge']['value']
            first(run, 'AuthRequest')['metadata']['code_challenge']['value'] = other
        path = os.path.join('evaluation', 'traces', 'extended-model', f'{kind}-{i + 1:02d}.jsonl')
        with open(os.path.join(ROOT, path), 'w') as f:
            f.write(''.join(json.dumps(e) + '\n' for e in run))
        derived[path] = kind

paths = list(live_paths.values()) + list(derived)
base, ext = check(BASE_MODEL, paths), check(EXT_MODEL, paths)

rows, ok = [], {'E1': 0, 'E2': 0, 'E3': 0, 'E4': 0}
for (kind, i), p in live_paths.items():
    o, b, x = outcome(kind, i), base[p], ext[p]
    if kind == 'pkce':
        hit = o == ['200'] and x == [] and b == []
        ok['E1'] += o == ['200'] and x == []
        ok['E2'] += b == []
    elif kind == 'no-pkce':
        hit = o == ['200'] and x == ['field:T1.code_challenge', 'field:T1.code_challenge_method', 'field:T4.code_verifier'] and b == []
        ok['E2'] += hit
    else:
        hit = o == ['400'] and 'missing:T5' in b and x == sorted(set(b) | {'constraint:C14'})
        ok['E3'] += hit
    rows.append({'trace': p, 'scenario': kind, 'token requests': o, 'base': b, 'extended': x, 'as predicted': hit})
for p, kind in derived.items():
    hit = ext[p] == [DERIVED[kind]]
    ok['E4'] += hit
    rows.append({'trace': p, 'scenario': kind, 'base': base[p], 'extended': ext[p], 'as predicted': hit})

jar = hashlib.sha256(open(os.path.join(TOOL, 'msc-logger-2.jar'), 'rb').read()).hexdigest()
model = hashlib.sha256(open(os.path.join(TOOL, 'config', EXT_MODEL), 'rb').read()).hexdigest()
json.dump({'jar_sha256': jar, 'extended_model_sha256': model, 'rows': rows}, open(os.path.join(HERE, 'extended-model.json'), 'w'), indent=1)
den = {'E1': N, 'E2': 2 * N, 'E3': N, 'E4': len(derived)}
with open(os.path.join(HERE, 'extended-model.md'), 'w') as f:
    f.write(f'# Extended model: PKCE, iss, and the claims of the ID Token\n\nJar SHA-256 {jar[:16]}..., extended model SHA-256 {model[:16]}...\n\n')
    f.write('| Prediction | Runs or traces in agreement |\n|---|---|\n')
    for k in den:
        f.write(f'| {k} | {ok[k]}/{den[k]} |\n')
    f.write('\n| Trace | Scenario | Token requests (HTTP status) | Base model (C1-C7) | Extended model | As predicted |\n|---|---|---|---|---|---|\n')
    for r in rows:
        f.write(f"| {r['trace']} | {r['scenario']} | {' '.join(r.get('token requests', [])) or '-'} | {', '.join(r['base']) or 'none'} | {', '.join(r['extended']) or 'none'} | {'yes' if r['as predicted'] else 'NO'} |\n")
print(open(os.path.join(HERE, 'extended-model.md')).read())
