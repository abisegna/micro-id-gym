import subprocess, json, sys, os, glob, tempfile
JAVA = subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip() + '/bin/java'
old, new, model = sys.argv[1], sys.argv[2], sys.argv[3]
logs = sorted(glob.glob('docs/**/*.jsonl', recursive=True))
logs = [l for l in logs if os.path.getsize(l) > 0]
def run(jar, chunk, out):
    subprocess.run([JAVA, '-cp', jar, 'eu.fbk.msclogger.conformance.Checker', model] + chunk + ['--json', out], capture_output=True)
    return json.load(open(out))
same = diff = c7 = 0; texts = set()
for i in range(0, len(logs), 200):
    chunk = logs[i:i+200]
    a = run(old, chunk, tempfile.mktemp()); b = run(new, chunk, tempfile.mktemp())
    ka = json.dumps(a, sort_keys=True); 
    ra = a if isinstance(a, list) else a.get('traces', a.get('results', a))
    rb = b if isinstance(b, list) else b.get('traces', b.get('results', b))
    if i == 0: print('shape', type(ra), (list(ra[0].keys()) if isinstance(ra, list) else list(ra.keys())[:5]))
    for x, y in zip(ra, rb):
        cx = [v['code'] for v in x.get('violations', x.get('deviations', []))]; cy = [v['code'] for v in y.get('violations', y.get('deviations', []))]
        if cx == cy: same += 1
        else: diff += 1; print('DIFF', x.get('trace', x.get('file')))
        for v in y.get('violations', y.get('deviations', [])):
            if v['code'].endswith(':C7') or 'absent' in v.get('message',''):
                c7 += 1; texts.add(v['message'].split('observed ')[-1][:90].replace('1','N').replace('2','N'))
print('logs', len(logs), 'same codes', same, 'different', diff, 'C7-type items', c7)
for t in sorted(texts)[:12]: print('  ', t)
