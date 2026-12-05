"""Two additional analyses of the recorded traces, run with the same MSC Checker and the same expected deviations.

1. Browser only: the trace without the back-channel events (Client <-> AS), checked against the reference model
   restricted to what the browser can observe (T1-T3 and the constraints among them). It measures which expected
   deviations can still be reported when only the browser traffic is captured.
2. Single-message baseline: a passive monitor that checks each labeled event on its own against the fields,
   values, and locations of its transition, and the single-event constraint C1, with no completeness, order,
   cross-message, or absence check, in the style of the passive tests of the testing tool of Micro-Id-Gym.

Usage: python3 evaluation/channels_baseline.py
Writes evaluation/channels-baseline.md and evaluation/channels-baseline.json.
"""
import collections, copy, json, os, subprocess, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2')
JAVA = os.path.join(os.environ.get('JAVA_HOME', '/usr'), 'bin', 'java')
MODEL = os.path.join(TOOL, 'config', 'reference-oidc-code-confidential.json')
expected = json.load(open(os.path.join(HERE, 'expected.json')))
model = json.load(open(MODEL))

BACK = {('Client', 'AS'), ('AS', 'Client')}
BACK_T = {t['id'] for t in model['transitions'] if (t['src'], t['dst']) in BACK}


def refs(c):
    return {v.split('.')[0] for k, v in c.items() if k in ('field', 'other', 'transition', 'target') and isinstance(v, str)}


browser_model = copy.deepcopy(model)
browser_model['name'] += ' (browser-visible part)'
browser_model['transitions'] = [t for t in model['transitions'] if t['id'] not in BACK_T]
browser_model['constraints'] = [c for c in model['constraints'] if not (refs(c) & BACK_T)]


def run_checker(model_path, traces):
    out = tempfile.NamedTemporaryFile(suffix='.json', delete=False).name
    subprocess.run([JAVA, '-cp', os.path.join(TOOL, 'msc-logger-2.jar'), 'eu.fbk.msclogger.conformance.Checker',
                    model_path] + traces + ['--json', out], check=True, stdout=subprocess.DEVNULL)
    return {r['run']: sorted({v['code'] for v in r['violations']}) for r in json.load(open(out))}


def baseline(events):
    """Checks each event alone against its transition, as a single-message passive test would."""
    codes = set()
    by_label = {t['label']: t for t in model['transitions']}
    one_of = [c for c in model['constraints'] if c.get('type') == 'oneOf']
    for e in events:
        t = by_label.get(e['label'])
        if not t or (e['src'], e['dst']) != (t['src'], t['dst']):
            continue
        md = e.get('metadata', {})
        for f in t.get('required', []):
            if f not in md:
                codes.add(f"field:{t['id']}.{f}")
        for f, v in t.get('values', {}).items():
            if f in md:
                a, b = md[f]['value'], v
                if f in model.get('caseInsensitive', []):
                    a, b = a.lower(), b.lower()
                if a != b:
                    codes.add(f"value:{t['id']}.{f}")
        for f, loc in t.get('locations', {}).items():
            if f in md and md[f].get('location') != loc:
                codes.add(f"location:{t['id']}.{f}")
        if e.get('anomalous'):
            codes.add(f"malformed:{t['id']}")
        for c in one_of:
            tid, f = c['field'].split('.')
            if tid == t['id'] and f in md and md[f]['value'] not in c['values']:
                codes.add(f"constraint:{c['id']}")
    return sorted(codes)


tmp = tempfile.mkdtemp()
bm_path = os.path.join(HERE, 'reference-browser-only.json')
json.dump(browser_model, open(bm_path, 'w'), indent=1)
full_paths, browser_paths = [], []
for trace in expected:
    p = os.path.join(ROOT, trace)
    full_paths.append(p)
    q = os.path.join(tmp, trace.replace('/', '__'))
    with open(q, 'w') as out:
        for line in open(p):
            e = json.loads(line)
            if (e['src'], e['dst']) not in BACK:
                out.write(line)
    browser_paths.append(q)
full = run_checker(MODEL, full_paths)
browser = run_checker(bm_path, browser_paths)

rows = []
for trace, info, p, q in zip(expected, expected.values(), full_paths, browser_paths):
    exp = set(info['expected'])
    events = [json.loads(l) for l in open(p)]
    rows.append(dict(trace=trace, base=info['base'], operator=info['operator'], category=info['category'],
                     expected=sorted(exp), checker=full[p], browser=browser[q], baseline=baseline(events)))

json.dump(rows, open(os.path.join(HERE, 'channels-baseline.json'), 'w'), indent=1)


BACK_CODES = ('T4', 'T5', 'C5', 'C6', 'C7', 'TokenRequest')
BACK_OPS = ('insert-error', 'insert-anomalous')  # both insert a back-channel event (see mutate.py)


def browser_visible(r):
    if r['operator'] in BACK_OPS:
        return set()
    return {c for c in r['expected'] if not any(k in c for k in BACK_CODES)}


def verdict(r, key):
    got = set(r[key])
    exp = set(r['expected'])
    return dict(all=exp <= got, any=bool(exp & got) if exp else not got, clean=not (got - exp))


groups = collections.OrderedDict()
for r in rows:
    if r['operator'] == 'none':
        g = 'conforming runs'
    elif r['operator'] == 'live':
        g = 'live: ' + r['base']
    elif r['operator'].startswith('limit-'):
        g = 'limit: ' + r['operator'][6:]
    else:
        g = r['operator']
    groups.setdefault(g, []).append(r)

lines = ['# Browser-only capture and single-message baseline', '',
         'For each group of traces: number of traces in which every expected deviation is reported '
         '(for conforming runs: no deviation reported), by MSC Checker on the full trace, by the same '
         'checker on the browser-visible part of the trace with the browser-visible model, and by the single-message '
         'baseline on the full trace.', '',
         '| Traces | n | Expected deviations | MSC Checker, full trace | MSC Checker, browser only | Single-message baseline |',
         '|---|---|---|---|---|---|']
tot = collections.Counter()
for g, rs in groups.items():
    n = len(rs)
    c = sum(bool(verdict(r, 'checker')['all'] and (r['expected'] or not r['checker'])) for r in rs)
    b = sum(bool(verdict(r, 'browser')['all'] and (r['expected'] or not r['browser'])) for r in rs)
    s = sum(bool(verdict(r, 'baseline')['all'] and (r['expected'] or not r['baseline'])) for r in rs)
    v = sum(bool(browser_visible(r) <= set(r['browser']) and (browser_visible(r) or not r['browser'] or not r['expected'] or set(r['browser']) <= set(r['expected'])) and (r['expected'] or not r['browser'])) for r in rs)
    tot.update(n=n, c=c, b=b, s=s, v=v)
    lines.append(f"| {g} | {n} | {', '.join(rs[0]['expected']) or 'none'} | {c} | {b} | {s} |")
lines.append(f"| **All** | {tot['n']} | | {tot['c']} | {tot['b']} | {tot['s']} |")
controls = [r for r in rows if r['operator'].startswith('limit-idtoken')]   # coverage controls inside the ID Token
profile = [r for r in rows if r not in controls]
ctrl_codes = sum(len(r['expected']) for r in controls)
exp_codes = sum(len(r['expected']) for r in profile)
back_codes = sum(len(set(r['expected']) - browser_visible(r)) for r in profile)
benign = [r for r in rows if not r['expected'] and not r['operator'].startswith('limit-idtoken')]
lines += ['', '## Deviation level', '',
          f"- Expected deviations of the profile: {exp_codes}; needing evidence from the back channel (back channel only, or relating both channels): {back_codes}.",
          f"- Coverage controls inside the ID Token (not deviations of the profile; neither check decodes the token): {ctrl_codes}.",
          '', '| | MSC Checker, full trace | MSC Checker, browser only | Single-message baseline |', '|---|---|---|---|']
rec = {k: sum(len(set(r['expected']) & set(r[k])) for r in profile) for k in ('checker', 'browser', 'baseline')}
fa = {k: sum(bool(r[k]) for r in benign) for k in ('checker', 'browser', 'baseline')}
lines.append(f"| Expected deviations reported (of {exp_codes}) | {rec['checker']} | {rec['browser']} | {rec['baseline']} |")
for label, sub in (('in-profile runs', [r for r in benign if not r['operator'].startswith('limit-')]),
                   ('legitimate repetitions outside the linear profile: two logins, reloaded login',
                    [r for r in benign if r['operator'].startswith('limit-')])):
    fa = {k: sum(bool(r[k]) for r in sub) for k in ('checker', 'browser', 'baseline')}
    lines.append(f"| Traces without expected deviations with an alert: {label} (of {len(sub)}) | {fa['checker']} | {fa['browser']} | {fa['baseline']} |")
open(os.path.join(HERE, 'channels-baseline.md'), 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))


# Ledger: each expected deviation by the evidence it needs, and whether each check reports it.
FRONT_T, BACK_T_IDS = ('T1', 'T2', 'T3'), ('T4', 'T5')
BOTH = ('constraint:C5', 'constraint:C6', 'constraint:C7', 'order:T3<T4')


def evidence(code, r):
    if code == 'nonce-mismatch':
        return 'inside the ID Token (neither check decodes it)'
    if code in BOTH:
        return 'both channels'
    if r['operator'] in BACK_OPS or any(t in code for t in BACK_T_IDS) or 'TokenRequest' in code:
        return 'back channel only'
    return 'browser only'


ledger = collections.OrderedDict((k, collections.Counter()) for k in
                                 ('browser only', 'back channel only', 'both channels',
                                  'inside the ID Token (neither check decodes it)'))
rows_ledger = []
for r in rows:
    for c in r['expected']:
        k = evidence(c, r)
        ledger[k].update(n=1, full=c in r['checker'], browser=c in r['browser'], baseline=c in r['baseline'])
        rows_ledger.append(dict(trace=r['trace'], code=c, evidence=k, checker=c in r['checker'],
                                browser=c in r['browser'], baseline=c in r['baseline']))
json.dump(rows_ledger, open(os.path.join(HERE, 'channels-ledger.json'), 'w'), indent=1)
out = ['', '## Ledger of the expected deviations by the evidence they need', '',
       '| Evidence needed | Expected | MSC Checker, whole trace | MSC Checker, browser only | Single-message baseline |',
       '|---|---|---|---|---|']
CONTROL = 'inside the ID Token (neither check decodes it)'
for k, c in ledger.items():
    if k != CONTROL:
        out.append(f"| {k} | {c['n']} | {c['full']} | {c['browser']} | {c['baseline']} |")
t = sum((c for k, c in ledger.items() if k != CONTROL), collections.Counter())
out.append(f"| **All expected deviations of the profile** | {t['n']} | {t['full']} | {t['browser']} | {t['baseline']} |")
c = ledger[CONTROL]
out.append(f"| Coverage control: {CONTROL} (not a deviation of the profile) | {c['n']} | {c['full']} | {c['browser']} | {c['baseline']} |")
open(os.path.join(HERE, 'channels-baseline.md'), 'a').write('\n'.join(out) + '\n')
print('\n'.join(out))
