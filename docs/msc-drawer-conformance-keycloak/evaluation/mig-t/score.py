"""Runs the MIG-T passive suite on a list of traces and scores it like the checks of channels_baseline.py.

Usage (from the folder msc-drawer-conformance-keycloak):
  python3 evaluation/mig-t/score.py [--list FILE] [--out PREFIX] [trace ...]

  trace        events.jsonl paths (absolute, or relative to msc-drawer-conformance-keycloak)
  --list FILE  more traces: a .json file whose keys are trace paths (e.g. evaluation/expected.json) or a text
               file with one path per line
  --out PREFIX write PREFIX.json (per-trace results) and PREFIX.md (tables); otherwise print the tables only

Each trace is converted with events_to_http.py and all traces are run in one JVM by MigtOffline. A test that fails
reports the deviation code it is named after (field:T1.state, value:..., location:..., constraint:C3); "pass" and
"not applicable" report nothing. Traces listed in evaluation/expected.json are scored as in channels_baseline.py:
expected deviations reported (318 for the full list, excluding the 10 coverage controls inside the ID Token), split
by the evidence they need (browser only, back channel only, both channels), traces in which every expected
deviation is reported, and alerts on traces without expected deviations. Traces not in expected.json are listed
with their reported codes only.
"""
import argparse, collections, json, os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
from events_to_http import convert  # noqa: E402

expected = json.load(open(os.path.join(ROOT, 'evaluation', 'expected.json')))

# Same classification as channels_baseline.py (copied: that script runs its whole evaluation when imported).
BACK_OPS = ('insert-error', 'insert-anomalous')
BACK_T_IDS = ('T4', 'T5')
BOTH = ('constraint:C5', 'constraint:C6', 'constraint:C7', 'order:T3<T4')
CONTROL = 'inside the ID Token (neither check decodes it)'


def evidence(code, r):
    if code == 'nonce-mismatch':
        return CONTROL
    if code in BOTH:
        return 'both channels'
    if r['operator'] in BACK_OPS or any(t in code for t in BACK_T_IDS) or 'TokenRequest' in code:
        return 'back channel only'
    return 'browser only'


def rel(p):
    a = os.path.abspath(p if os.path.isabs(p) else os.path.join(ROOT, p))
    return os.path.relpath(a, ROOT), a


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('traces', nargs='*')
    ap.add_argument('--list')
    ap.add_argument('--out')
    a = ap.parse_args()
    traces = list(a.traces)
    if a.list:
        traces += list(json.load(open(a.list))) if a.list.endswith('.json') else \
            [l.strip() for l in open(a.list) if l.strip() and not l.startswith('#')]
    if not traces:
        ap.error('no traces')

    tmp = tempfile.mkdtemp(prefix='migt-')
    files = {}
    for i, t in enumerate(traces):
        r, p = rel(t)
        f = os.path.join(tmp, f'{i:04d}.json')
        json.dump(convert(p), open(f, 'w'))
        files[f] = r
    env = dict(os.environ, MIGT_LOG=os.environ.get('MIGT_LOG', os.path.join(tmp, 'migt.log')))
    out = subprocess.run([os.path.join(HERE, 'migt.sh'), os.path.join(HERE, 'msg_def.json'),
                          os.path.join(HERE, 'oidc-profile-suite.json')] + list(files),
                         check=True, capture_output=True, text=True, env=env).stdout
    res = json.loads(out)
    if len(files) == 1:   # MigtOffline prints a flat object for a single messages file
        res = {list(files)[0]: res}

    rows = []
    for f, r in files.items():
        tests = res[f]
        row = dict(trace=r, results=tests, migt=sorted(n for n, v in tests.items() if v == 'fail'),
                   not_applicable=sorted(n for n, v in tests.items() if v == 'not applicable'))
        if r in expected:
            row.update(base=expected[r]['base'], operator=expected[r]['operator'],
                       category=expected[r]['category'], expected=expected[r]['expected'])
        rows.append(row)

    lines = report(rows)
    print('\n'.join(lines))
    if a.out:
        json.dump(rows, open(a.out + '.json', 'w'), indent=1)
        open(a.out + '.md', 'w').write('\n'.join(lines) + '\n')


def report(rows):
    scored = [r for r in rows if 'expected' in r]
    other = [r for r in rows if 'expected' not in r]
    lines = ['# MIG-T passive suite (oidc-profile-suite.json) on recorded traces', '']
    if other:
        lines += ['## Traces not in expected.json (not scored)', '', '| Trace | Failed tests | Not applicable |', '|---|---|---|']
        lines += [f"| {r['trace']} | {', '.join(r['migt']) or 'none'} | {len(r['not_applicable'])} |" for r in other]
        lines.append('')
    if not scored:
        return lines

    groups = collections.OrderedDict()
    for r in scored:
        op = r['operator']
        g = 'conforming runs' if op == 'none' else 'live: ' + r['base'] if op == 'live' else \
            'limit: ' + op[6:] if op.startswith('limit-') else op
        groups.setdefault(g, []).append(r)
    lines += ['## By group', '', 'Traces in which every expected deviation is reported (for traces without expected '
              'deviations: no deviation reported), and traces with a code reported that is not expected.', '',
              '| Traces | n | Expected deviations | All expected reported | With a code not expected |', '|---|---|---|---|---|']
    tot = collections.Counter()
    for g, rs in groups.items():
        ok = sum(set(r['expected']) <= set(r['migt']) and (bool(r['expected']) or not r['migt']) for r in rs)
        extra = sum(bool(set(r['migt']) - set(r['expected'])) for r in rs)
        tot.update(n=len(rs), ok=ok, extra=extra)
        lines.append(f"| {g} | {len(rs)} | {', '.join(rs[0]['expected']) or 'none'} | {ok} | {extra} |")
    lines.append(f"| **All** | {tot['n']} | | {tot['ok']} | {tot['extra']} |")

    ledger = collections.OrderedDict((k, collections.Counter()) for k in
                                     ('browser only', 'back channel only', 'both channels', CONTROL))
    for r in scored:
        for c in r['expected']:
            ledger[evidence(c, r)].update(n=1, rep=int(c in r['migt']))
    lines += ['', '## Expected deviations reported, by the evidence they need', '',
              '| Evidence needed | Expected | Reported by the MIG-T suite |', '|---|---|---|']
    for k, c in ledger.items():
        if k != CONTROL:
            lines.append(f"| {k} | {c['n']} | {c['rep']} |")
    t = sum((c for k, c in ledger.items() if k != CONTROL), collections.Counter())
    lines.append(f"| **All expected deviations of the profile** | {t['n']} | {t['rep']} |")
    c = ledger[CONTROL]
    lines.append(f"| Coverage control: {CONTROL} (not a deviation of the profile) | {c['n']} | {c['rep']} |")

    benign = [r for r in scored if not r['expected'] and not r['operator'].startswith('limit-idtoken')]
    lines += ['', '## Alerts on traces without expected deviations', '', '| Traces | n | With an alert |', '|---|---|---|']
    for label, sub in (('in-profile runs', [r for r in benign if not r['operator'].startswith('limit-')]),
                       ('legitimate repetitions outside the linear profile: two logins, reloaded login',
                        [r for r in benign if r['operator'].startswith('limit-')])):
        lines.append(f"| {label} | {len(sub)} | {sum(bool(r['migt']) for r in sub)} |")
    extra = collections.Counter(c for r in scored for c in set(r['migt']) - set(r['expected']))
    lines += ['', '## Codes reported but not expected (all scored traces)', '']
    lines += [f'- {c}: {n} traces' for c, n in sorted(extra.items())] or ['- none']
    return lines


if __name__ == '__main__':
    main()
