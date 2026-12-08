"""Rechecks the recorded runs of python-social-auth and authentik with the unchanged models of the evaluation
(only C1 set to the deployment), with the frozen MSC Checker, and scores U1-U3 of ../README-unchanged-model.md.
Writes unchanged/ (derived models and events), unchanged-report.json and unchanged-results.md."""
import hashlib, json, os, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
KC = os.path.join(REPO, 'docs', 'msc-drawer-known-cves')
AKD = os.path.join(REPO, 'docs', 'msc-drawer-conformance-authentik-saml')
CFG = os.path.join(REPO, 'frontend', 'msc-logger-2', 'config')
JAR = os.environ.get('MSC_JAR', os.path.join(REPO, 'docs', 'msc-drawer-prospective-dex', 'frozen', 'msc-logger-2-fcaa97d.jar'))
JAR_SHA = 'b188ecdf7171c123fd9c1c10d4a1dbe756be93af0e0e9f70b1aaede490ee07b2'
sha = lambda p: hashlib.sha256(open(p, 'rb').read()).hexdigest()
assert sha(JAR) == JAR_SHA, 'not the frozen jar'
JH = os.environ.get('JAVA_HOME') or subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip()
JAVA = os.path.join(JH, 'bin', 'java')
OUT = os.path.join(HERE, 'unchanged')
os.makedirs(OUT, exist_ok=True)

MODELS = {
    'social-auth/nonce': (os.path.join(CFG, 'reference-oidc-code-confidential-nonce.json'), 'f0f37ae0b2cd54f4',
                          ['http://localhost:5050/complete/oidc-kc/']),
    'social-auth/base': (os.path.join(CFG, 'reference-oidc-code-confidential.json'), 'e0e6b86bb4e4c8dc',
                         ['http://localhost:5050/complete/oidc-kc/']),
    'authentik/saml': (os.path.join(REPO, 'docs', 'msc-drawer-conformance-saml', 'reference-saml-sso.json'), 'd0af10d8fc4f5fdf',
                       ['http://localhost:9100/source/saml/kc/acs/', 'http://localhost:9101/source/saml/kc/acs/']),
}
pred = json.load(open(os.path.join(HERE, 'unchanged-predictions.json')))
SA = {r['run']: r for r in json.load(open(os.path.join(HERE, 'social-auth-report.json')))}
AK = {r['run']: r for r in json.load(open(os.path.join(AKD, 'oracle-report.json')))}


def model(key):
    src, prefix, c1 = MODELS[key]
    assert sha(src).startswith(prefix), (src, 'model changed')
    m = json.load(open(src))
    [c for c in m['constraints'] if c['id'] == 'C1'][0]['values'] = c1
    p = os.path.join(OUT, key.replace('/', '-') + '.json')
    json.dump(m, open(p, 'w'), indent=1)
    return p


def events(run, src_dir, drop_appaccess):
    p = os.path.join(src_dir, 'runs', run, 'events.jsonl')
    if not drop_appaccess:
        return p
    ev = [json.loads(l) for l in open(p)]
    keep, dropped = [], set()
    for e in ev:
        if e.get('label') == 'AppAccess':
            dropped.add(e.get('exchange'))
            continue
        if e.get('inResponseTo') in dropped and e not in keep:   # the response to the dropped request
            continue
        keep.append(e)
    q = os.path.join(OUT, 'events-' + run + '.jsonl')
    open(q, 'w').write(''.join(json.dumps(e) + '\n' for e in keep))
    return q


report = {}
for key in MODELS:
    m = model(key)
    runs = list(SA) if key.startswith('social-auth') else list(AK)
    files = [events(r, KC if key.startswith('social-auth') else AKD, key.startswith('social-auth')) for r in runs]
    out = os.path.join(OUT, key.replace('/', '-') + '-checker.json')
    subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', m] + files + ['--json', out],
                   check=True, stdout=subprocess.DEVNULL)
    got = {}
    for x, r in zip(json.load(open(out)), runs):
        got[r] = sorted({v['code'] for v in x['violations']})
    report[key] = {r: dict(report=got[r], predicted=pred[key][r], published=(SA if key.startswith('social') else AK)[r]['checker'])
                   for r in runs}
json.dump(report, open(os.path.join(HERE, 'unchanged-report.json'), 'w'), indent=1)

L = ['# Known vulnerabilities rechecked with the unchanged models', '',
     'Recorded runs, frozen MSC Checker; models of the evaluation with only C1 set to the deployment.', '',
     '| Case | Model | Scenario | Release | Runs | Reported (unchanged model) | Reported (adapted model, published) |',
     '|---|---|---|---|---|---|---|']
for key, rs in report.items():
    cells = {}
    for r, x in rs.items():
        if key.startswith('social'):
            scen, rel = SA[r]['scenario'], SA[r]['version']
        else:
            scen, rel = AK[r]['scenario'], {'9100': '2026.8.1', '9101': '2026.8.2'}[AK[r]['port']]
        cells.setdefault((scen, rel), []).append(x)
    for (scen, rel), xs in cells.items():
        col = lambda f: ' / '.join(sorted({', '.join(f(x)) or 'none' for x in xs}))
        L.append(f"| {key.split('/')[0]} | {key.split('/')[1]} | {scen} | {rel} | {len(xs)} | {col(lambda x: x['report'])} | {col(lambda x: x['published'])} |")
L += ['', '| Prediction (fixed before the check) | Runs in agreement |', '|---|---|']
for k, name in (('social-auth/nonce', 'U1'), ('social-auth/base', 'U2'), ('authentik/saml', 'U3')):
    rs = report[k]
    L.append(f"| {name}: {k}, report as predicted | {sum(x['report'] == x['predicted'] for x in rs.values())}/{len(rs)} |")
open(os.path.join(HERE, 'unchanged-results.md'), 'w').write('\n'.join(L) + '\n')
print('\n'.join(L))
