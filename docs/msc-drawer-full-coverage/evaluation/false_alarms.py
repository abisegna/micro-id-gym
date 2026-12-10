"""Conforming logins of the 40-Client measurement flagged with the relaxed profile, current MSC Checker (M1, M3-M5).
The two PAR Clients are taken from the rerun in ../par (the stored logs predate M3). Writes false-alarms.md."""
import glob, json, os, re, subprocess, tempfile, collections
HERE = os.path.dirname(os.path.abspath(__file__)); DOCS = os.path.abspath(os.path.join(HERE, '..', '..'))
TOOL = os.path.abspath(os.path.join(DOCS, '..', 'frontend', 'msc-logger-2')); JAR = os.path.join(TOOL, 'msc-logger-2.jar')
JAVA = os.path.join(subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
M = os.path.join(DOCS, 'msc-drawer-measurement'); PAR = os.path.join(HERE, '..', 'par')
NEW = json.load(open(os.path.join(TOOL, 'config', 'reference-oidc-code-confidential.json')))
def current(model_path):
    """The stored per-Client model with the changes of this study (C3 flag, PAR, form_post locations) taken from the current model."""
    m = json.load(open(model_path))
    for c in m['constraints']:
        if c['id'] == 'C3': c['failIfOtherUnobserved'] = True
    m['auxiliary'] = sorted(set(m.get('auxiliary', [])) | {'PushedAuthRequest', 'PushedAuthResponse'})
    m['pushedAuthorization'] = NEW['pushedAuthorization']
    for t, n in zip(m['transitions'], NEW['transitions']):
        if 'alternativeLocations' in n: t['alternativeLocations'] = n['alternativeLocations']
    f = tempfile.NamedTemporaryFile('w', suffix='.json', delete=False); json.dump(m, f); f.close(); return f.name
rows = []
for f in sorted(glob.glob(os.path.join(M, 'work', 'checker-relaxed-*.json'))):
    slug = f.split('checker-relaxed-')[1][:-5]
    src = PAR if os.path.exists(os.path.join(PAR, 'work', f'checker-relaxed-{slug}.json')) else M
    runs = [r['run'] for r in json.load(open(os.path.join(src, 'work', f'checker-relaxed-{slug}.json'))) if 'conforming' in r['run']]
    model = current(os.path.join(src, 'runs', '_models', slug + '.relaxed.json'))
    res = os.path.join(tempfile.mkdtemp(), 'r.json')
    subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', model] + runs + ['--json', res], cwd=DOCS, check=True, capture_output=True)
    for x in json.load(open(res)):
        rows.append((slug, os.path.basename(os.path.dirname(x['run'])), sorted({v['code'] for v in x['violations']}),
                     [v['message'][:160] for v in x['violations']][:3], 'PAR rerun' if src == PAR else ''))
flagged = [r for r in rows if r[2]]
by = collections.defaultdict(list)
for r in flagged: by[r[0]].append(r)
md = f"Conforming logins: {len(rows)}; flagged with the relaxed profile: {len(flagged)}; Clients: {len(by)}\n\n| Client | Runs flagged | Codes | First message |\n|---|---|---|---|\n"
for k, v in sorted(by.items()): md += f"| {k} | {len(v)} | {', '.join(v[0][2])} | {v[0][3][0] if v[0][3] else ''} |\n"
open(os.path.join(HERE, 'false-alarms.md'), 'w').write(md); print(md)
