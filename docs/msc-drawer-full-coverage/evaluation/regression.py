"""R1-R2 of PROTOCOL.md: every stored run of the unmodified Clients (conformance apps and library Clients,
prospective test, 40-Client measurement) re-checked with MSC Checker before and after M1, on its own model
with the flag of M1. Lists the runs whose codes differ and counts the flagged conforming logins.
Usage: JAR_BEFORE=<jar before M1> python3 regression.py"""
import glob, json, os, re, subprocess, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
DOCS = os.path.abspath(os.path.join(HERE, '..', '..'))
TOOL = os.path.abspath(os.path.join(DOCS, '..', 'frontend', 'msc-logger-2'))
JAR, JAR_BEFORE = os.path.join(TOOL, 'msc-logger-2.jar'), os.environ['JAR_BEFORE']
JAVA = os.path.join(subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
BASE = os.path.join(TOOL, 'config', 'reference-oidc-code-confidential.json')

def flagged(model):
    s = open(model).read()
    if '"failIfOtherUnobserved"' not in s:
        s = re.sub(r'("id":\s*"C3",\s*"type":\s*"equal",)', r'\1 "failIfOtherUnobserved": true,', s)
    f = tempfile.NamedTemporaryFile('w', suffix='.json', delete=False); f.write(s); f.close(); return f.name

SETS = []   # (label, stored report, model, cwd)
for f in sorted(glob.glob(os.path.join(DOCS, 'msc-drawer-measurement', 'work', 'checker-*.json'))):
    prof, slug = re.match(r'checker-(strict|relaxed)-(.+)\.json', os.path.basename(f)).groups()
    SETS.append((f'measurement {prof} {slug}', f, os.path.join(DOCS, 'msc-drawer-measurement', 'runs', '_models', slug + ('.relaxed' if prof == 'relaxed' else '') + '.json'), DOCS))
for d, pre in (('msc-drawer-conformance-apps', 'apps-checker-'), ('msc-drawer-prospective', 'prospective-checker-'), ('msc-drawer-prospective-gatekeeper-5.2.0-rc2', 'prospective-checker-')):
    for f in sorted(glob.glob(os.path.join(DOCS, d, 'evaluation', pre + '*.json'))):
        slug = os.path.basename(f)[len(pre):-5]
        m = os.path.join(DOCS, d, 'runs', '_models', slug + '.json')
        if os.path.exists(m): SETS.append((f'{d} {slug}', f, m, os.path.join(DOCS, d)))
SETS.append(('msc-drawer-conformance-clients keycloak', os.path.join(DOCS, 'msc-drawer-conformance-clients', 'evaluation', 'clients-checker.json'), BASE, os.path.join(DOCS, 'msc-drawer-conformance-clients')))

def run(jar, model, runs, cwd):
    res = os.path.join(tempfile.mkdtemp(), 'r.json')
    p = subprocess.run([JAVA, '-cp', jar, 'eu.fbk.msclogger.conformance.Checker', model] + runs + ['--json', res], cwd=cwd, capture_output=True, text=True)
    return None if p.returncode or not os.path.exists(res) else {r['run']: r for r in json.load(open(res))}

tot = dict(runs=0, changed=0, conforming=0, flagged_before=0, flagged_after=0)
changed, errors = [], []
for label, stored, model, cwd in SETS:
    runs = [r['run'] for r in json.load(open(stored))]
    fm = flagged(model)
    b, a = run(JAR_BEFORE, fm, runs, cwd), run(JAR, fm, runs, cwd)
    if b is None or a is None: errors.append(label); continue
    for r in runs:
        cb, ca = sorted({v['code'] for v in b[r]['violations']}), sorted({v['code'] for v in a[r]['violations']})
        tot['runs'] += 1
        if 'conforming' in r and not label.startswith('measurement relaxed'):
            tot['conforming'] += 1; tot['flagged_before'] += bool(cb); tot['flagged_after'] += bool(ca)
        if cb != ca:
            tot['changed'] += 1; changed.append(dict(set=label, run=r, added=sorted(set(ca) - set(cb)), removed=sorted(set(cb) - set(ca))))
json.dump(dict(sets=[s[0] for s in SETS], totals=tot, changed=changed, errors=errors), open(os.path.join(HERE, 'regression.json'), 'w'), indent=1)
md = (f"Sets: {len(SETS)} (errors: {errors or 'none'})\n\nRuns re-checked: {tot['runs']}; runs whose codes changed with M1: {tot['changed']}\n\n"
      f"Conforming logins (strict models): {tot['conforming']}; flagged before M1: {tot['flagged_before']}; after: {tot['flagged_after']}\n")
for c in changed: md += f"\n- {c['set']}: {c['run'][-70:]} added {c['added']} removed {c['removed']}"
open(os.path.join(HERE, 'regression.md'), 'w').write(md + '\n'); print(md)
