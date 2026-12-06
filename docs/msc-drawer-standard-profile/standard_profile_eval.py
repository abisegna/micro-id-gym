#!/usr/bin/env python3
"""Recheck the recorded runs of the unmodified Clients with a profile that requires only what the standards require.

No run is repeated and MSC Checker is not changed: the script reads the event logs recorded by
../msc-drawer-conformance-apps (7 Clients, 140 runs) and ../msc-drawer-prospective (4 Clients, 80 runs), derives the
standard profile from the reference model of each Client, and runs the same MSC Checker twice on each log, with the
strict profile (as recorded) and with the standard profile.

Standard profile = strict profile without the requirements that RFC 6749 and OIDC Core do not make mandatory:
  model      T1: state, nonce not required;  T2, T3: state not required;  T4: Authorization header not required
             (also in the refresh grant); constraints C1-C7 unchanged
  Phase 2    the relevance criterion "header Authorization" of the token request is dropped. The pipeline is not run
             again: the criterion is removed from the recorded events (anomaly 'missing header Authorization' of a
             TokenRequest), which is what the pipeline would record without it.
"""
import json, os, subprocess, sys, hashlib
HERE = os.path.dirname(os.path.abspath(__file__))
DOCS = os.path.dirname(HERE)
TOOL = os.path.join(os.path.dirname(DOCS), 'frontend', 'msc-logger-2')
JAR = os.path.join(TOOL, 'msc-logger-2.jar')
JAVA = os.path.join(os.environ.get('JAVA_HOME') or subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
EXPERIMENTS = ['msc-drawer-conformance-apps', 'msc-drawer-prospective']
DROP = {'T1': ['state', 'nonce'], 'T2': ['state'], 'T3': ['state'], 'T4': ['Authorization']}
REMOVED = {'field:T1.state', 'field:T1.nonce', 'field:T2.state', 'field:T3.state', 'field:T4.Authorization'}
CRITERION = 'missing header Authorization'

def standard_model(m):
    m = json.loads(json.dumps(m))
    m['name'] += ' - standard profile (mandatory requirements only)'
    for t in m['transitions']:
        for f in DROP.get(t['id'], []):
            t['required'] = [x for x in t['required'] if x != f]
            t.get('locations', {}).pop(f, None)
    for a in m.get('auxiliaryAfter', []):
        a['required'] = [x for x in a.get('required', []) if x != 'Authorization']
        a.get('locations', {}).pop('Authorization', None)
    return m

def standard_events(src, dst):
    """Returns True if every anomaly of the token requests of the log is the dropped criterion."""
    only = True
    with open(dst, 'w') as out:
        for line in open(src):
            e = json.loads(line)
            if e.get('label') == 'TokenRequest' and any(a != CRITERION for a in (e.get('anomalies') or [])):
                only = False
            if e.get('label') == 'TokenRequest' and CRITERION in (e.get('anomalies') or []):
                e['anomalies'] = [a for a in e['anomalies'] if a != CRITERION]
                e['anomalous'] = bool(e['anomalies'])
            out.write(json.dumps(e) + '\n')
    return only

def check(model, logs):
    out = os.path.join(HERE, 'work', '_report.json')
    subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', model] + logs + ['--json', out], check=True, stdout=subprocess.DEVNULL)
    return {os.path.basename(os.path.dirname(x['run'])): sorted({v['code'] for v in x['violations']}) for x in json.load(open(out))}

rows = []
for exp in EXPERIMENTS:
    runs_dir = os.path.join(DOCS, exp, 'runs')
    for mf in sorted(os.listdir(os.path.join(runs_dir, '_models'))):
        client = mf[:-5]
        strict_model = os.path.join(runs_dir, '_models', mf)
        os.makedirs(os.path.join(HERE, 'models'), exist_ok=True)
        std_model = os.path.join(HERE, 'models', mf)
        json.dump(standard_model(json.load(open(strict_model))), open(std_model, 'w'), indent=1)
        runs = sorted(r for r in os.listdir(runs_dir) if r.rsplit('-', 1)[0].startswith(client + '-') and
                      r[len(client) + 1:].rsplit('-', 1)[0] in ('conforming', 'state-forged', 'state-removed', 'code-removed'))
        std_logs, only = [], {}
        for r in runs:
            d = os.path.join(HERE, 'work', r); os.makedirs(d, exist_ok=True)
            only[r] = standard_events(os.path.join(runs_dir, r, 'events.jsonl'), os.path.join(d, 'events.jsonl'))
            std_logs.append(os.path.join(d, 'events.jsonl'))
        strict = check(strict_model, [os.path.join(runs_dir, r, 'events.jsonl') for r in runs])
        std = check(std_model, std_logs)
        for r in runs:
            scen = r[len(client) + 1:].rsplit('-', 1)[0]
            idp = json.load(open(os.path.join(runs_dir, r, 'idp-events.json')))
            rows.append(dict(experiment=exp, client=client, scenario=scen, run=r, idp_events=idp, strict=strict[r], standard=std[r],
                             removed=sorted(REMOVED | ({'malformed:T4'} if only[r] else set()))))

conf = [r for r in rows if r['scenario'] == 'conforming']
fault = ('state-forged', 'state-removed')
res = {
 'runs': len(rows), 'conforming': len(conf),
 'strict_conforming_reported': sum(bool(r['strict']) for r in conf),
 'standard_conforming_reported': sum(bool(r['standard']) for r in conf),
 'S1': all((bool(r['standard']) == (r['client'] in ('vouch-proxy', 'gatekeeper'))) and set(r['standard']) <= {'unexpected:anomalous'} for r in conf),
 'S2': sum(set(r['standard']) == set(r['strict']) - set(r['removed']) for r in rows),
 'S3_C7': sum(('constraint:C7' in r['standard']) == ('constraint:C7' in r['strict']) for r in rows),
 'S3_T4': sum(('missing:T4' in r['standard']) == ('missing:T4' in r['strict']) for r in rows),
}
json.dump(dict(summary=res, runs=rows), open(os.path.join(HERE, 'standard-profile-report.json'), 'w'), indent=1)
L = ['# Standard profile on the recorded runs of the unmodified Clients', '',
     f"MSC Checker jar SHA-256 `{hashlib.sha256(open(JAR,'rb').read()).hexdigest()[:16]}…`; {res['runs']} recorded runs, {res['conforming']} conforming logins.", '',
     '| Client | Scenario | Runs | Strict profile | Standard profile |', '|---|---|---|---|---|']
seen = {}
for r in rows:
    seen.setdefault((r['client'], r['scenario'], ', '.join(r['strict']) or 'none', ', '.join(r['standard']) or 'none'), []).append(r['run'])
for (c, s, a, b), rs in seen.items():
    L.append(f'| {c} | {s} | {len(rs)} | {a} | {b} |')
L += ['', '| Check | Result |', '|---|---|',
      f"| Conforming logins reported, strict profile | {res['strict_conforming_reported']}/{res['conforming']} |",
      f"| Conforming logins reported, standard profile | {res['standard_conforming_reported']}/{res['conforming']} |",
      f"| S1 | {'holds' if res['S1'] else 'FAILS'} |",
      f"| S2 | {res['S2']}/{res['runs']} |", f"| S3 (C7 unchanged) | {res['S3_C7']}/{res['runs']} |", f"| S3 (missing T4 unchanged) | {res['S3_T4']}/{res['runs']} |"]
open(os.path.join(HERE, 'standard-profile-results.md'), 'w').write('\n'.join(L) + '\n')
print('\n'.join(L[-8:]))
