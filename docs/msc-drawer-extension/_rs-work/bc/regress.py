"""Regression gate of tag backlog. Old = the jar and the models of the commit before the item; new = the jar and the
models of the tree. Every stored capture (*.jsonl holding events, anywhere below docs/msc-drawer-extension, the
directory of this tag excluded) is checked against every reference-*.json model that both sides ship, and the two
complete reports are compared. A difference is "explained" only if it is confined to the rows and violations of the
requirement ids given with --ids (the requirements the item adds); everything else is listed as unexplained.
Usage: python3 regress.py <old jar> <new jar> <dir with the old models> <scratch dir> <output json> [--ids I14,I15]"""
import glob, json, os, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
EXT = os.path.abspath(os.path.join(HERE, '..', '..'))
ROOT = os.path.dirname(os.path.dirname(EXT))
OLD, NEW, OLDCFG, TMP, OUT = sys.argv[1:6]
IDS = tuple(sys.argv[sys.argv.index('--ids') + 1].split(',')) if '--ids' in sys.argv else ()
CODES = tuple('constraint:' + i for i in IDS)
CFG = os.path.join(ROOT, 'frontend', 'msc-logger-2', 'config')
JAVA = os.path.join(subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')


def captures():
    out = []
    for d, _, fs in os.walk(EXT):
        if os.path.join('_rs-work', 'bc') in d:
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
    r.pop('conforms', None)
    return r


if __name__ == '__main__':
    files = captures()
    os.makedirs(TMP, exist_ok=True)
    rel = lambda f: os.path.relpath(f, EXT)
    summary = {'captures': len(files), 'ids': list(IDS), 'models': {}, 'models_only_new': []}
    tot = [0, 0, 0]
    for m in sorted(glob.glob(os.path.join(CFG, 'reference-*.json'))):
        name = os.path.basename(m)
        old_model = os.path.join(OLDCFG, name)
        if not os.path.exists(old_model):
            summary['models_only_new'].append(name)
            continue
        a = run(OLD, old_model, files, os.path.join(TMP, 'old.json'))
        b = run(NEW, m, files, os.path.join(TMP, 'new.json'))
        raw, unexpl, errors_both, status, viol = [], [], 0, {}, {i: [] for i in IDS}
        for f in files:
            if 'error' in a[f] and 'error' in b[f] and a[f] == b[f]:
                errors_both += 1
                continue
            if a[f] != b[f]:
                raw.append(rel(f))
                if 'error' in a[f] or 'error' in b[f]:
                    unexpl.append([rel(f), 'checker error on one side'])
                elif strip(a[f]) != strip(b[f]):
                    unexpl.append([rel(f), 'differs outside ' + ','.join(IDS)])
            for c in b[f].get('constraints', []):
                if c.get('id') in IDS:
                    k = c['id'] + ' ' + str(c.get('status'))
                    status[k] = status.get(k, 0) + 1
                    if c.get('status') == 'fail' and rel(f) not in viol[c['id']]:
                        viol[c['id']].append(rel(f))
        # a capture that another process was still writing differs between the two passes: check it again, both sides
        # back to back; if the two reports now agree, the difference came from the file, not from the jar or the model
        still, rewritten = [], []
        for u in unexpl:
            f = os.path.join(EXT, u[0])
            a2 = run(OLD, old_model, [f], os.path.join(TMP, 'old1.json'))[f]
            b2 = run(NEW, m, [f], os.path.join(TMP, 'new1.json'))[f]
            if 'error' not in a2 and 'error' not in b2 and strip(a2) == strip(b2):
                rewritten.append(u[0])
            else:
                still.append(u)
        unexpl = still
        summary['models'][name] = {'compared': len(files), 'same_error_both_sides': errors_both, 'differ': len(raw),
                                   'unexplained': len(unexpl), 'unexplained_list': unexpl, 'changed_during_run_rechecked_identical': rewritten, 'new_rows': status,
                                   'new_violations': viol, 'differing_captures': raw}
        tot[0] += len(files); tot[1] += len(raw); tot[2] += len(unexpl)
        print(name, 'compared', len(files), 'differ', len(raw), 'unexplained', len(unexpl), status, flush=True)
    summary['total'] = {'compared': tot[0], 'differ': tot[1], 'unexplained': tot[2]}
    json.dump(summary, open(OUT, 'w'), indent=1)
    print('TOTAL compared', tot[0], 'differ', tot[1], 'unexplained', tot[2], flush=True)
