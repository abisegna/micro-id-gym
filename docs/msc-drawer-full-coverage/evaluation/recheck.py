"""Re-checks stored traces with MSC Checker before and after M1, on the same model with the flag of M1, and lists
the runs whose codes differ: the effect of M1 alone.
Usage: python3 recheck.py  (writes recheck.json and recheck.md next to this file)"""
import json, os, re, subprocess, tempfile, collections
HERE = os.path.dirname(os.path.abspath(__file__))
DOCS = os.path.abspath(os.path.join(HERE, '..', '..'))
TOOL = os.path.abspath(os.path.join(DOCS, '..', 'frontend', 'msc-logger-2'))
JAR = os.path.join(TOOL, 'msc-logger-2.jar')
JAR_BEFORE = os.environ['JAR_BEFORE']   # the jar of the commit before M1, extracted with git show
JAVA = os.path.join(subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
CFG = os.path.join(TOOL, 'config')
KC = os.path.join(DOCS, 'msc-drawer-known-cves')

def flagged(model):
    """The model with M1 (C3 fails when no message of the capture carries the state of the callback)."""
    s = open(model).read()
    if '"failIfOtherUnobserved"' not in s:
        s, n = re.subn(r'("id":\s*"C3",\s*"type":\s*"equal",)', r'\1 "failIfOtherUnobserved": true,', s)
    f = tempfile.NamedTemporaryFile('w', suffix='.json', delete=False); f.write(s); f.close()
    return f.name

# (name, stored report, model, cwd of the stored run paths)
SETS = [
    ('fastapi-sso', 'msc-drawer-known-cves/evaluation/cve-checker.json', os.path.join(CFG, 'reference-oidc-code-confidential.json'), KC),
    ('better-auth (state in cookie)', 'msc-drawer-known-cves/evaluation/ba-cookie-checker.json', os.path.join(CFG, 'reference-oidc-code-confidential.json'), KC),
    ('better-auth (our application fixed)', 'msc-drawer-known-cves/evaluation/ba-fixed-checker.json', os.path.join(CFG, 'reference-oidc-code-confidential.json'), KC),
    ('Authlib (four scenarios)', 'msc-drawer-known-cves/evaluation/authlib-checker.json', os.path.join(CFG, 'reference-oidc-code-confidential.json'), KC),
    ('Authlib (login CSRF)', 'msc-drawer-known-cves/evaluation/authlib-csrf-checker.json', os.path.join(CFG, 'reference-oidc-code-confidential.json'), KC),
    ('python-social-auth', 'msc-drawer-known-cves/evaluation/social-auth-checker.json', os.path.join(CFG, 'reference-oidc-code-confidential-nonce-appaccess.json'), KC),
    ('authentik (SAML)', 'msc-drawer-conformance-authentik-saml/oracle-checker.json', os.path.join(DOCS, 'msc-drawer-conformance-authentik-saml', 'reference-saml-authentik.json'), os.path.join(DOCS, 'msc-drawer-conformance-authentik-saml')),
    ('mutated traces, Keycloak', 'msc-drawer-conformance-keycloak/evaluation/report.json', os.path.join(CFG, 'reference-oidc-code-confidential.json'), os.path.join(DOCS, 'msc-drawer-conformance-keycloak')),
    ('holdout round 3', 'msc-drawer-holdout/round-3/checker-report.json', os.path.join(DOCS, 'msc-drawer-holdout', 'round-3', 'checker', 'reference-model.json'), DOCS),
]

out, changed = [], []
for name, stored, model, cwd in SETS:
    runs = [r['run'] for r in json.load(open(os.path.join(DOCS, stored)))]
    def run(jar):
        res = os.path.join(tempfile.mkdtemp(), 'r.json')
        p = subprocess.run([JAVA, '-cp', jar, 'eu.fbk.msclogger.conformance.Checker', flagged(model)] + runs + ['--json', res],
                           cwd=cwd, capture_output=True, text=True)
        return None if p.returncode != 0 or not os.path.exists(res) else {r['run']: r for r in json.load(open(res))}
    before, new = run(JAR_BEFORE), run(JAR)
    if before is None or new is None:
        out.append(dict(set=name, error='checker failed')); continue
    old = [before[r] for r in runs]
    n_changed = 0
    for r in old:
        a = sorted({v['code'] for v in r['violations']}); b = sorted({v['code'] for v in new[r['run']]['violations']})
        if a != b:
            n_changed += 1
            changed.append(dict(set=name, run=r['run'], added=sorted(set(b) - set(a)), removed=sorted(set(a) - set(b))))
    out.append(dict(set=name, runs=len(old), changed=n_changed))
    json.dump([new[r] for r in runs], open(os.path.join(HERE, 'recheck-' + re.sub(r'[^a-z0-9]+', '-', name.lower()).strip('-') + '.json'), 'w'), indent=1)

json.dump(dict(sets=out, changed=changed), open(os.path.join(HERE, 'recheck.json'), 'w'), indent=1)
with open(os.path.join(HERE, 'recheck.md'), 'w') as f:
    f.write('| Set | Runs | Runs whose codes changed |\n|---|---|---|\n')
    for o in out: f.write(f"| {o['set']} | {o.get('runs', '-')} | {o.get('changed', o.get('error'))} |\n")
    f.write('\n| Set | Run | Added | Removed |\n|---|---|---|---|\n')
    for c in changed: f.write(f"| {c['set']} | {c['run'][-60:]} | {', '.join(c['added'])} | {', '.join(c['removed'])} |\n")
print(open(os.path.join(HERE, 'recheck.md')).read())
