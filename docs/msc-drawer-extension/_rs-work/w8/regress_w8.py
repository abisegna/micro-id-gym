"""Regression gate for tag w8. Old = the HEAD jar with the HEAD models; new = the jar rebuilt from HEAD plus the W8
change, with the models of the tree (only reference-wsfed-sso.json differs: W8, W9 added). Every stored capture
(*.jsonl holding events, anywhere below docs/msc-drawer-extension) is checked against every shipped reference-*.json
model. The two complete reports are compared; the only differences allowed are the rows of W8 and W9,
their violations, and 'conforms' where one of the two is violated.
Usage: python3 regress_w8.py <old jar> <new jar> <dir of the HEAD copy of reference-wsfed-sso.json> <scratch dir>"""
import glob, json, os, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
EXT = os.path.abspath(os.path.join(HERE, '..', '..'))
ROOT = os.path.dirname(os.path.dirname(EXT))
OLD, NEW, OLDCFG, TMP = sys.argv[1:5]
CFG = os.path.join(ROOT, 'frontend', 'msc-logger-2', 'config')
JAVA = os.path.join(subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
MODELS = sorted(glob.glob(os.path.join(CFG, 'reference-*.json')))
SKIP = 'reference-token-presentation.json'   # modified in the tree by another task (r7), not by w8: compared with the HEAD copy on both sides


def captures():
    out = []
    for d, _, fs in os.walk(EXT):
        if os.path.join('_rs-work', 'w8') in d:
            continue
        for f in fs:
            if f.endswith('.jsonl'):
                p = os.path.join(d, f)
                try:
                    txt = open(p, errors='replace').read()
                except OSError:
                    continue
                if '"label"' in txt:
                    out.append(p)
    return sorted(out)


def run(jar, model, files, out):
    res = {}
    for i in range(0, len(files), 150):
        chunk = files[i:i + 150]
        r = subprocess.run([JAVA, '-cp', jar, 'eu.fbk.msclogger.conformance.Checker', model] + chunk + ['--json', out],
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        if r.returncode != 0 or not os.path.exists(out):
            for f in chunk:
                r1 = subprocess.run([JAVA, '-cp', jar, 'eu.fbk.msclogger.conformance.Checker', model, f, '--json', out],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
                try:
                    res[f] = json.load(open(out))[0]
                except Exception:
                    res[f] = {'error': (r1.stderr.strip().splitlines() or ['?'])[-1][:200]}
            continue
        for x in json.load(open(out)):
            res[x['run']] = x
        os.remove(out)
    return res


def strip(rep):
    r = json.loads(json.dumps(rep))
    r['constraints'] = [c for c in r.get('constraints', []) if c.get('id') not in ('W8', 'W9')]
    r['violations'] = [v for v in r.get('violations', []) if v.get('code') not in ('constraint:W8', 'constraint:W9')]
    return r


if __name__ == '__main__':
    files = captures()
    os.makedirs(TMP, exist_ok=True)
    summary = {'captures': len(files), 'models': {}}
    for m in MODELS:
        name = os.path.basename(m)
        old_model = os.path.join(OLDCFG, name) if os.path.exists(os.path.join(OLDCFG, name)) else m
        new_model = old_model if name == SKIP else m
        a = run(OLD, old_model, files, os.path.join(TMP, 'old.json'))
        b = run(NEW, new_model, files, os.path.join(TMP, 'new.json'))
        rel = lambda f: os.path.relpath(f, EXT)
        raw = [rel(f) for f in files if a[f] != b[f]]
        unexpl = [rel(f) for f in files if 'error' in a[f] or 'error' in b[f] or strip(b[f]) != strip(a[f])
                  or [k for k in a[f] if k not in ('constraints', 'violations', 'conforms') and a[f][k] != b[f].get(k)]
                  or (a[f].get('conforms') != b[f].get('conforms')
                      and not [v for v in b[f].get('violations', []) if v.get('code') in ('constraint:W8', 'constraint:W9')])]
        w8 = {}
        for f in files:
            for c in b[f].get('constraints', []):
                if c.get('id') in ('W8', 'W9'):
                    w8.setdefault(c['id'] + ' ' + str(c.get('status')), []).append(rel(f))
        summary['models'][name] = {'compared': len(files), 'raw_differ': len(raw), 'unexplained': len(unexpl),
                                   'unexplained_list': unexpl, 'old_keys': sorted({k for f in files for k in a[f]}),
                                   'w8_w9_status_counts': {k: len(v) for k, v in w8.items()},
                                   'w8_w9_evaluable': {k: v for k, v in w8.items() if 'not evaluable' not in k}}
        print(name, 'compared', len(files), 'raw differ', len(raw), 'unexplained', len(unexpl),
              {k: len(v) for k, v in w8.items()}, flush=True)
    json.dump(summary, open(os.path.join(HERE, 'regress-w8.json'), 'w'), indent=1)
    print('done', flush=True)
