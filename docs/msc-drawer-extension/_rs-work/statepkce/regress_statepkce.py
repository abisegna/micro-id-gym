"""Regression gate for tag statepkce. Old = the HEAD jar with the HEAD models; new = the jar rebuilt by build.sh from the
tree (its classes are byte-identical to HEAD: no source changed) with the models of the tree. Every stored capture
(*.jsonl holding events, anywhere below docs/msc-drawer-extension, this case's own directory excluded) is checked
against every shipped reference-*.json model, and the two complete reports are compared.
Allowed differences: the rows of C32 and C33 and their violations, in reference-oidc-code-confidential-extended.json
only, and only where (a) C32 fails in a capture whose old report already has field:T1.code_challenge, (b) C33 fails in
a capture whose old report already has constraint:C14; 'conforms' must not change anywhere.
Usage: python3 regress_statepkce.py <old jar> <new jar> <dir with the HEAD copies of the models> <scratch dir>"""
import glob, json, os, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
EXT = os.path.abspath(os.path.join(HERE, '..', '..'))
ROOT = os.path.dirname(os.path.dirname(EXT))
OLD, NEW, OLDCFG, TMP = sys.argv[1:5]
CFG = os.path.join(ROOT, 'frontend', 'msc-logger-2', 'config')
JAVA = os.path.join(subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
MODELS = sorted(glob.glob(os.path.join(CFG, 'reference-*.json')))
IDS = ('C32', 'C33')
CODES = ('constraint:C32', 'constraint:C33')


def captures():
    out = []
    for d, _, fs in os.walk(EXT):
        if os.path.join('_rs-work', 'statepkce') in d:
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
        if os.path.exists(out):
            os.replace(out, out + '.last')
        r = subprocess.run([JAVA, '-cp', jar, 'eu.fbk.msclogger.conformance.Checker', model] + chunk + ['--json', out],
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        if r.returncode != 0 or not os.path.exists(out):
            for f in chunk:
                if os.path.exists(out):
                    os.replace(out, out + '.last')
                r1 = subprocess.run([JAVA, '-cp', jar, 'eu.fbk.msclogger.conformance.Checker', model, f, '--json', out],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
                try:
                    res[f] = json.load(open(out))[0]
                except Exception:
                    res[f] = {'error': (r1.stderr.strip().splitlines() or ['?'])[-1][:200]}
            continue
        for x in json.load(open(out)):
            res[x['run']] = x
    return res


def strip(rep):
    r = json.loads(json.dumps(rep))
    r['constraints'] = [c for c in r.get('constraints', []) if c.get('id') not in IDS]
    r['violations'] = [v for v in r.get('violations', []) if v.get('code') not in CODES]
    return r


if __name__ == '__main__':
    files = captures()
    os.makedirs(TMP, exist_ok=True)
    rel = lambda f: os.path.relpath(f, EXT)
    summary = {'captures': len(files), 'models': {}}
    for m in MODELS:
        name = os.path.basename(m)
        old_model = os.path.join(OLDCFG, name)
        a = run(OLD, old_model, files, os.path.join(TMP, 'old.json'))
        b = run(NEW, m, files, os.path.join(TMP, 'new.json'))
        raw, unexpl, errors_both, new_fail = [], [], 0, {'C32': [], 'C33': []}
        status = {}
        for f in files:
            if 'error' in a[f] and 'error' in b[f] and a[f] == b[f]:
                errors_both += 1
                continue
            if a[f] != b[f]:
                raw.append(rel(f))
            why = None
            if 'error' in a[f] or 'error' in b[f]:
                why = 'checker error on one side'
            elif strip(a[f]) != strip(b[f]):
                why = 'differs outside C32/C33'
            elif a[f].get('conforms') != b[f].get('conforms'):
                why = 'conforms changed'
            else:
                old_codes = {v['code'] for v in a[f].get('violations', [])}
                new_codes = {v['code'] for v in b[f].get('violations', [])}
                if 'constraint:C32' in new_codes and 'field:T1.code_challenge' not in old_codes:
                    why = 'C32 violated without field:T1.code_challenge in the old report'
                if 'constraint:C33' in new_codes and 'constraint:C14' not in old_codes:
                    why = 'C33 violated without constraint:C14 in the old report'
                for i in IDS:
                    if 'constraint:' + i in new_codes:
                        new_fail[i].append(rel(f))
            if why:
                unexpl.append([rel(f), why])
            for c in b[f].get('constraints', []):
                if c.get('id') in IDS:
                    k = c['id'] + ' ' + str(c.get('status'))
                    status[k] = status.get(k, 0) + 1
        summary['models'][name] = {'compared': len(files), 'same_error_both_sides': errors_both, 'raw_differ': len(raw),
                                   'unexplained': len(unexpl), 'unexplained_list': unexpl, 'c32_c33_rows': status,
                                   'differing_captures': raw, 'c32_violated': new_fail['C32'], 'c33_violated': new_fail['C33']}
        print(name, 'compared', len(files), 'raw differ', len(raw), 'unexplained', len(unexpl), status, flush=True)
    json.dump(summary, open(os.path.join(HERE, 'regress-statepkce.json'), 'w'), indent=1)
    print('done', flush=True)
