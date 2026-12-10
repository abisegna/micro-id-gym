"""Amendment 5: every stored run re-checked before M6-M9 (jar of M5, model without the new requirements) and after
(current jar, model with C20-C25 for OIDC, C20-C23 for SAML). Lists the runs whose codes differ; the conforming logins
must not gain any item. Usage: JAR_BEFORE=<jar of M5> python3 regression_m6.py"""
import glob, json, os, re, subprocess, tempfile
HERE = os.path.dirname(os.path.abspath(__file__)); DOCS = os.path.abspath(os.path.join(HERE, '..', '..'))
TOOL = os.path.abspath(os.path.join(DOCS, '..', 'frontend', 'msc-logger-2')); CFG = os.path.join(TOOL, 'config')
JAR, JAR_BEFORE = os.path.join(TOOL, 'msc-logger-2.jar'), os.environ['JAR_BEFORE']
JAVA = os.path.join(subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
NEW_OIDC = {c['id']: c for c in json.load(open(os.path.join(CFG, 'reference-oidc-code-confidential-nonce-appaccess.json')))['constraints'] if c['id'] >= 'C20'}
OIDC_BASE = json.load(open(os.path.join(CFG, 'reference-oidc-code-confidential.json')))
SAML_NEW = json.load(open(os.path.join(CFG, 'reference-saml-sso.json')))
NEW_SAML = [c for c in SAML_NEW['constraints'] if c['id'] >= 'C20']

def models(path, relaxed=False):
    """(before, after): the stored model with the changes up to M5, and the same with M6-M9."""
    m = json.load(open(path))
    saml = any(t['label'] == 'ACS' for t in m['transitions'])
    if not saml:
        for c in m['constraints']:
            if c['id'] == 'C3': c['failIfOtherUnobserved'] = True
        m['auxiliary'] = sorted(set(m.get('auxiliary', [])) | {'PushedAuthRequest', 'PushedAuthResponse'})
        m['pushedAuthorization'] = OIDC_BASE['pushedAuthorization']
        for t, n in zip(m['transitions'], OIDC_BASE['transitions']):
            if 'alternativeLocations' in n: t['alternativeLocations'] = n['alternativeLocations']
    m['constraints'] = [c for c in m['constraints'] if not ('C20' <= c['id'] <= 'C29' and len(c['id']) == 3)]
    m.pop('trustedSigners', None)
    b = json.loads(json.dumps(m))
    if saml:
        m['constraints'] += NEW_SAML; m['trustedSigners'] = SAML_NEW['trustedSigners']
    else:
        app = any(t['id'] == 'T6' for t in m['transitions'])
        for k in ('C20', 'C21', 'C22', 'C23') + (() if relaxed or not app else ('C24', 'C25')):
            c = dict(NEW_OIDC[k])
            if not app and 'alsoTransitions' in c: c.pop('alsoTransitions')
            m['constraints'].append(c)
    out = []
    for x in (b, m):
        f = tempfile.NamedTemporaryFile('w', suffix='.json', delete=False); json.dump(x, f); f.close(); out.append(f.name)
    return out

SETS = []   # (label, stored report, model, cwd, relaxed)
for f in sorted(glob.glob(os.path.join(DOCS, 'msc-drawer-measurement', 'work', 'checker-*.json'))):
    prof, slug = re.match(r'checker-(strict|relaxed)-(.+)\.json', os.path.basename(f)).groups()
    par = os.path.join(HERE, '..', 'par', 'work', os.path.basename(f))
    if os.path.exists(par):
        SETS.append((f'PAR rerun {prof} {slug}', par, os.path.join(HERE, '..', 'par', 'runs', '_models', slug + ('.relaxed' if prof == 'relaxed' else '') + '.json'), DOCS, prof == 'relaxed'))
        continue
    SETS.append((f'measurement {prof} {slug}', f, os.path.join(DOCS, 'msc-drawer-measurement', 'runs', '_models', slug + ('.relaxed' if prof == 'relaxed' else '') + '.json'), DOCS, prof == 'relaxed'))
for d, pre in (('msc-drawer-conformance-apps', 'apps-checker-'), ('msc-drawer-prospective', 'prospective-checker-'), ('msc-drawer-prospective-gatekeeper-5.2.0-rc2', 'prospective-checker-')):
    for f in sorted(glob.glob(os.path.join(DOCS, d, 'evaluation', pre + '*.json'))):
        slug = os.path.basename(f)[len(pre):-5]; m = os.path.join(DOCS, d, 'runs', '_models', slug + '.json')
        if os.path.exists(m): SETS.append((f'{d} {slug}', f, m, os.path.join(DOCS, d), False))
KC = os.path.join(DOCS, 'msc-drawer-known-cves'); B = os.path.join(CFG, 'reference-oidc-code-confidential.json')
for name, stored, model, cwd in [
    ('conformance-clients keycloak', 'msc-drawer-conformance-clients/evaluation/clients-checker.json', B, os.path.join(DOCS, 'msc-drawer-conformance-clients')),
    ('fastapi-sso', 'msc-drawer-known-cves/evaluation/cve-checker.json', B, KC),
    ('better-auth (state in cookie)', 'msc-drawer-known-cves/evaluation/ba-cookie-checker.json', B, KC),
    ('better-auth (our application fixed)', 'msc-drawer-known-cves/evaluation/ba-fixed-checker.json', B, KC),
    ('Authlib (four scenarios)', 'msc-drawer-known-cves/evaluation/authlib-checker.json', B, KC),
    ('Authlib (login CSRF)', 'msc-drawer-known-cves/evaluation/authlib-csrf-checker.json', B, KC),
    ('python-social-auth', 'msc-drawer-known-cves/evaluation/social-auth-checker.json', os.path.join(CFG, 'reference-oidc-code-confidential-nonce-appaccess.json'), KC),
    ('authentik (SAML)', 'msc-drawer-conformance-authentik-saml/oracle-checker.json', os.path.join(DOCS, 'msc-drawer-conformance-authentik-saml', 'reference-saml-authentik.json'), os.path.join(DOCS, 'msc-drawer-conformance-authentik-saml')),
    ('SAML SSO (Keycloak)', 'msc-drawer-conformance-saml/oracle-checker.json', os.path.join(DOCS, 'msc-drawer-conformance-saml', 'reference-saml-sso.json'), os.path.join(DOCS, 'msc-drawer-conformance-saml')),
    ('mutated traces, Keycloak', 'msc-drawer-conformance-keycloak/evaluation/report.json', B, os.path.join(DOCS, 'msc-drawer-conformance-keycloak')),
    ('holdout round 3', 'msc-drawer-holdout/round-3/checker-report.json', os.path.join(DOCS, 'msc-drawer-holdout', 'round-3', 'checker', 'reference-model.json'), DOCS)]:
    SETS.append((name, os.path.join(DOCS, stored), model, cwd, False))

def run(jar, model, runs, cwd):
    res = os.path.join(tempfile.mkdtemp(), 'r.json')
    p = subprocess.run([JAVA, '-cp', jar, 'eu.fbk.msclogger.conformance.Checker', model] + runs + ['--json', res], cwd=cwd, capture_output=True, text=True)
    return None if p.returncode or not os.path.exists(res) else {r['run']: r for r in json.load(open(res))}

tot = dict(runs=0, changed=0, conforming=0, conforming_gained=0); changed, errors = [], []
for label, stored, model, cwd, relaxed in SETS:
    if not os.path.exists(stored) or not os.path.exists(model): errors.append(label + ' (missing file)'); continue
    runs = [r['run'] for r in json.load(open(stored))]
    mb, ma = models(model, relaxed)
    b, a = run(JAR_BEFORE, mb, runs, cwd), run(JAR, ma, runs, cwd)
    if b is None or a is None: errors.append(label); continue
    for r in runs:
        cb, ca = {v['code'] for v in b[r]['violations']}, {v['code'] for v in a[r]['violations']}
        tot['runs'] += 1; conf = 'conforming' in r
        tot['conforming'] += conf
        if cb != ca:
            tot['changed'] += 1; tot['conforming_gained'] += bool(conf and ca - cb)
            changed.append(dict(set=label, run=r, conforming=conf, added=sorted(ca - cb), removed=sorted(cb - ca)))
json.dump(dict(sets=[s[0] for s in SETS], totals=tot, changed=changed, errors=errors), open(os.path.join(HERE, 'regression-m6.json'), 'w'), indent=1)
md = (f"Sets: {len(SETS)} (errors: {errors or 'none'})\n\nRuns re-checked: {tot['runs']}; changed by M6-M9: {tot['changed']}\n\n"
      f"Conforming runs: {tot['conforming']}; conforming runs that gained an item: {tot['conforming_gained']}\n")
for c in changed: md += f"\n- {c['set']}: {c['run'][-60:]} added {c['added']} removed {c['removed']}"
open(os.path.join(HERE, 'regression-m6.md'), 'w').write(md + '\n'); print(md[:6000])
