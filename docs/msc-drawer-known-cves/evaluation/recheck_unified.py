"""Unified MSC Drawer (one jar for both sides, docs/msc-drawer-idp/tools/msc-logger-v3.jar) on the RECORDED captures of
the five development vulnerabilities (Client/SP side, honest Keycloak 26.4). No new runs.

Models (written to models-unified/): the v2 model of each deployment. Profile v2 of the reference model (FROZEN-v2.json)
is profile v1 (freeze e24527e1) plus C22 'via', C26, C27; v2_model() of ../msc-drawer-unseen/evaluation/recheck_v2.py
applies exactly these changes to a v1 deployment model. Here the deployment model is the frozen v2 reference model with
C1 set to the deployment's registered redirect URI (the deployment configuration, as in runner.models()), which yields
the same model; the relaxed variant is built as in runner.models(). The frozen files are only read.
SAML (authentik): profile v2 did not change the SAML reference model; two models are checked: the deployment model
recorded with the runs (../msc-drawer-conformance-authentik-saml/reference-saml-authentik.json) and the current frozen
reference-saml-sso.json with C1 set to authentik's ACS URLs.

Usage: python3 evaluation/recheck_unified.py   (writes models-unified/, evaluation/unified/, RESULTS-unified.md)"""
import glob, hashlib, json, os, re, subprocess

HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE); DOCS = os.path.dirname(ROOT)
TOOL = os.path.join(DOCS, '..', 'frontend', 'msc-logger-2')
JAR = os.path.join(DOCS, 'msc-drawer-idp', 'tools', 'msc-logger-v3.jar')
JAVA = os.path.join(subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
FROZEN = json.load(open(os.path.join(DOCS, 'msc-drawer-full-coverage', 'FROZEN-v2.json')))
AK = os.path.join(DOCS, 'msc-drawer-conformance-authentik-saml')
MODELS = os.path.join(ROOT, 'models-unified'); OUT = os.path.join(HERE, 'unified')
for d in (MODELS, OUT): os.makedirs(d, exist_ok=True)

def sha(p): return hashlib.sha256(open(p, 'rb').read()).hexdigest()

# the reference models are read as frozen (hashes of FROZEN-v2.json); the jar is the unified v3 jar
for m, h in FROZEN['models'].items():
    assert sha(os.path.join(TOOL, m)) == h, m + ' differs from FROZEN-v2.json'

def oidc_models(slug, redirect_uris, base):
    m = json.load(open(os.path.join(TOOL, 'config', base)))
    for c in m['constraints']:
        if c['id'] == 'C1': c['values'] = list(redirect_uris)
    strict = os.path.join(MODELS, slug + '.json'); json.dump(m, open(strict, 'w'), indent=1)
    drop = {'T1': {'state', 'nonce'}, 'T2': {'state'}, 'T3': {'state'}, 'T4': {'Authorization'}}
    for t in m['transitions']: t['required'] = [f for f in t.get('required', []) if f not in drop.get(t['id'], set())]
    m['constraints'] = [c for c in m['constraints'] if c.get('profile') != 'strict']
    relaxed = os.path.join(MODELS, slug + '.relaxed.json'); json.dump(m, open(relaxed, 'w'), indent=1)
    return {'strict': strict, 'relaxed': relaxed}

def saml_models():
    rec = os.path.join(MODELS, 'authentik-saml.recorded.json')
    json.dump(json.load(open(os.path.join(AK, 'reference-saml-authentik.json'))), open(rec, 'w'), indent=1)
    m = json.load(open(os.path.join(TOOL, 'config', 'reference-saml-sso.json')))
    for c in m['constraints']:
        if c['id'] == 'C1': c['values'] = ['http://localhost:9100/source/saml/kc/acs/', 'http://localhost:9101/source/saml/kc/acs/']
    ref = os.path.join(MODELS, 'authentik-saml.reference.json'); json.dump(m, open(ref, 'w'), indent=1)
    # the SAML model has no OIDC field to relax: 'strict' and 'relaxed' are the same model
    return {'strict': rec, 'relaxed': rec, 'reference-sso (strict=relaxed)': ref}

KC = os.path.join(ROOT, 'runs')
CASES = [
    dict(case='fastapi-sso', cve='CVE-2025-14546', req='C7', dir=KC, prefix='fastapi-sso-', affected='0.18.0', fixed='0.19.0',
         attack=['state-forged', 'state-removed'], models=lambda: oidc_models('fastapi-sso', ['http://localhost:5050/cb'], 'reference-oidc-code-confidential.json')),
    dict(case='authlib', cve='CVE-2025-68158', req=['C26', 'C7', 'C23'], dir=KC, prefix='authlib-', affected='1.6.5', fixed='1.6.6',
         attack=['login-csrf', 'state-foreign-valid'], models=lambda: oidc_models('authlib', ['http://localhost:5050/cb'], 'reference-oidc-code-confidential.json')),
    dict(case='better-auth (state in cookie)', cve='CVE-2026-67335', req='C7', dir=KC, prefix='cookie-better-auth-', affected='1.6.1', fixed='1.6.2',
         attack=['state-forged'], models=lambda: oidc_models('better-auth-cookie', ['http://localhost:5050/api/auth/oauth2/callback/kc'], 'reference-oidc-code-confidential.json')),
    dict(case='python-social-auth', cve='CVE-2026-115910', req='C9', dir=KC, prefix='socialauth-', affected='6.1.1', fixed='6.2.0',
         attack=['nonce-foreign-valid'], models=lambda: oidc_models('socialauth', ['http://localhost:5050/complete/oidc-kc/'], 'reference-oidc-code-confidential-nonce-appaccess.json')),
    dict(case='authentik SAML', cve='CVE-2026-94612', req='C8', dir=os.path.join(AK, 'runs'), prefix='', affected='9100', fixed='9101',
         attack=['confusion-foreign-sp'], models=saml_models),
]

def parse(case, name):
    """(release, scenario) of a run folder name, or None for smoke runs / other folders."""
    if case['prefix']:
        m = re.fullmatch(re.escape(case['prefix']) + r'([0-9.]+)-(.+)-(\d+)', name)
        return (m.group(1), m.group(2)) if m else None
    m = re.fullmatch(r'(.+)-(9100|9101)-(\d+)', name)
    return (m.group(2), m.group(1)) if m else None

def check(model, files, tag):
    out = os.path.join(OUT, tag + '.json')
    subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', model] + files + ['--json', out],
                   check=True, stdout=subprocess.DEVNULL)
    return {os.path.basename(os.path.dirname(x['run'])): sorted({v['code'] for v in x['violations']}) for x in json.load(open(out))}

summary, lines = [], ['# Unified MSC Drawer on the recorded captures of the five development vulnerabilities', '',
    f'Jar: `docs/msc-drawer-idp/tools/msc-logger-v3.jar` (SHA-256 `{sha(JAR)[:16]}…`). Models: profile v2 of the reference model '
    '(hashes of FROZEN-v2.json checked), deployment models in `models-unified/`. No new runs: the recorded `events.jsonl` '
    'files are re-checked. Generated by `evaluation/recheck_unified.py`; per-run reports in `evaluation/unified/`.', '',
    'Detected = the requirement that names the flaw is violated in every attack run of the affected release and in none of '
    'the fixed release.', '']
per_run = {}
for case in CASES:
    runs = {}
    for d in sorted(glob.glob(os.path.join(case['dir'], '*'))):
        rs = parse(case, os.path.basename(d))
        if rs and os.path.exists(os.path.join(d, 'events.jsonl')): runs[os.path.basename(d)] = rs
    files = [os.path.join(case['dir'], n, 'events.jsonl') for n in runs]
    models = case['models']()
    res = {p: check(m, files, f"{case['case'].split()[0]}.{p.split()[0]}") for p, m in models.items()}
    per_run[case['case']] = {n: {p: res[p][n] for p in res} for n in runs}
    reqs = case['req'] if isinstance(case['req'], list) else [case['req']]
    lines += [f"## {case['case']} ({case['cve']}), requirement {', '.join(reqs)}", '',
              '| Release | Scenario | Runs | ' + ' | '.join(f'{q} violated ({p})' for q in reqs for p in res) + ' | Violations (strict, union over runs) |',
              '|---|---|---|' + '---|' * (len(res) * len(reqs)) + '---|']
    groups = {}
    for n, rs in runs.items(): groups.setdefault(rs, []).append(n)
    for (rel, sc), ns in sorted(groups.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        cells = [f"{sum('constraint:' + q in res[p][n] for n in ns)}/{len(ns)}" for q in reqs for p in res]
        union = sorted({v for n in ns for v in res['strict'][n]})
        lines.append(f"| {rel}{' (affected)' if rel == case['affected'] else ' (fixed)'} | {sc} | {len(ns)} | " + ' | '.join(cells) + f" | {', '.join(union) or 'none'} |")
    for sc, q in [(sc, q) for sc in case['attack'] for q in reqs]:
        req = 'constraint:' + q
        row = {'case': case['case'], 'cve': case['cve'], 'requirement': q, 'scenario': sc}
        for p in res:
            aff = [n for n, rs in runs.items() if rs == (case['affected'], sc)]
            fix = [n for n, rs in runs.items() if rs == (case['fixed'], sc)]
            row[p] = {'affected': f"{sum(req in res[p][n] for n in aff)}/{len(aff)}", 'fixed': f"{sum(req in res[p][n] for n in fix)}/{len(fix)}",
                      'detected': len(aff) > 0 and all(req in res[p][n] for n in aff) and not any(req in res[p][n] for n in fix)}
        conf = [n for n, rs in runs.items() if rs[1] == 'conforming']
        row['conforming_flagged'] = {p: f"{sum(bool([v for v in res[p][n] if v.startswith('constraint:')]) for n in conf)}/{len(conf)}" for p in res}
        row['conforming_any_deviation'] = {p: f"{sum(bool(res[p][n]) for n in conf)}/{len(conf)}" for p in res}
        summary.append(row)
    lines.append('')

lines += ['## Summary', '', '| Case | Attack scenario | Requirement | Affected violating | Fixed violating | Detected | Conforming runs with a constraint violation (strict; relaxed) | Conforming runs with any deviation (strict; relaxed) |',
          '|---|---|---|---|---|---|---|---|']
for r in summary:
    lines.append(f"| {r['case']} | {r['scenario']} | {r['requirement']} | {r['strict']['affected']} | {r['strict']['fixed']} | {'yes' if r['strict']['detected'] else 'NO'} | "
                 f"{r['conforming_flagged']['strict']}; {r['conforming_flagged']['relaxed']} | {r['conforming_any_deviation']['strict']}; {r['conforming_any_deviation']['relaxed']} |")

NOTES = """## Notes

- **Authlib, C26 (login CSRF of profile v2) does not separate the releases, in either scenario: 0/5 on both.** C26 forbids
  T6 (access to the application) and any `access_token`/`id_token` returned by the Client to the browser after a C3
  violation. In these captures neither can occur: the Authlib deployment model has no T6 (the configuration of Phases 1
  and 2 labels no protected resource; the login completes in the response to the callback itself, `200 /cb Login
  completed`), and the Client returns no token to the browser (`Client -> User-Agent Response 200`, no token field).
  **The releases are
  nevertheless separated by requirements already in profile v1:** in the advisory's login-CSRF scenario by C7 (no token
  request after a mismatching state; 5/5 vs 0/5) and C23 (no token request after a callback that answers no flow of this
  browser; 5/5 vs 0/5), and in `state-foreign-valid` by C7 (5/5 vs 0/5). With the v3 jar C3 is violated in the
  login-CSRF runs although the victim's browser sent no authorization request (`failIfOtherUnobserved`: T1 is not
  observed), and C22 (with `via: User-Agent`) is violated because the victim's browser exchanged no message with the AS.
  This differs from the earlier report on these captures (`evaluation/authlib-csrf-results.md`, jar `fcaa97d`), where
  only `missing:T1, missing:T2` were reported for 1.6.5. C22 and C3 are violated in the fixed release too (it receives
  the same callback); only the "no token request" requirements C7/C23 separate the releases, as intended.
- **better-auth, `state-removed`** is not an attack scenario of the advisory in these captures: neither release sends a
  token request (both answer 500), so C7 holds in both (0/5, 0/5); the advisory scenario is `state-forged`.
- **authentik, `confusion-unsolicited`** (outside the advisory): C8 is violated in both releases (5/5, 5/5), because
  2026.8.2 still accepts an unsolicited assertion addressed to this SP under `allow_idp_initiated` (README-authentik.md);
  the model is SP-initiated and flags it. This is not a flag of the fixed release in the advisory scenario.
- **authentik with the current `reference-saml-sso.json`** (third C8 column): C8 separates the releases in the same way;
  every run also reports `field:T*.RelayState` (the generic model requires RelayState, authentik's Source sends none),
  so 10/10 conforming runs show a field deviation under that model; none shows a constraint violation.
- Conforming runs: no constraint violation in any case under either profile. Field deviations in conforming runs:
  fastapi-sso `field:T1.nonce` (strict only, nonce not sent); better-auth `field:T4.Authorization`, `malformed:T4`,
  `unexpected:Error` in both profiles (as in the original report: client_secret_post and an error page after login).

### Proposal only (not applied)

C26 binds a login CSRF to T6 or to tokens in the browser; a Client whose login completes in the callback response
itself, without a labelled T6, leaves C26 nothing to observe. Where the Client does exchange the code (Authlib), C7 and
C23 already cover it. A generic requirement covering Clients that neither exchange a code visibly nor expose T6 would
need a session observable (e.g. a session cookie set by the Client in the response to a C3-violating callback); this is
a proposal for a future profile, not used in any number above.
"""
lines += ['', NOTES]
json.dump({'summary': summary, 'runs': per_run}, open(os.path.join(OUT, 'summary.json'), 'w'), indent=1)
open(os.path.join(ROOT, 'RESULTS-unified.md'), 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
