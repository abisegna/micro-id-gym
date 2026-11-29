"""Capture fidelity of MSC Logger 2 on the live runs of oracle_eval.py.

The reference sequence of each run is built without the logger: the front-channel messages from the requests made by
the browser driver (browser.log), and the back-channel messages from the log of the token requests that the test Client
writes itself (token.log, one line per token request with the HTTP status of its response). Each reference message gets its sender, receiver, and protocol role from the request path and the
status code, by rules written from the OIDC flow and independent of the logger's labeling configuration.
The captured events are then compared with the reference sequence, position by position.

Usage: python3 evaluation/fidelity_eval.py [--tls]   (after oracle_eval.py [--tls])
Writes evaluation/fidelity-results.md and evaluation/fidelity-report.json.
"""
import collections, itertools, json, os, re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
import sys
TLS = '--tls' in sys.argv
SUFFIX = '-tls' if TLS else ''
AS_HOST = 'localhost:8443' if TLS else 'localhost:8080'
ACTOR = {'localhost:5050': 'Client', AS_HOST: 'AS'}
runs = json.load(open(os.path.join(HERE, f'oracle-report{SUFFIX}.json')))


def role_request(path, has_code):
    if path == '/login':
        return 'LoginInit'
    if path.endswith('/openid-connect/auth'):
        return 'AuthRequest'
    if path == '/cb':
        return 'Callback'
    return 'Request'


def role_response(req_role, status, loc):
    if status >= 400:
        return 'Error'
    if req_role == 'LoginInit' and status == 302:
        return 'AuthRedirect'
    if status == 302 and loc and loc.endswith('/cb'):
        return 'AuthResponse'
    return 'Response'


def reference(run):
    log = open(os.path.join(ROOT, 'runs', run['run'], 'browser.log')).read()
    tl = os.path.join(ROOT, 'runs', run['run'], 'token.log')
    token_requests = [int(l.split()[-1]) for l in open(tl)] if os.path.exists(tl) else []
    host, seq = 'localhost:5050', []
    for line in log.splitlines():
        m = re.match(r'^  (\d+) (\S+)(?: -> (\S+))?$', line)
        if not m:
            if line.startswith('submit credentials'):
                host = AS_HOST
            continue
        status, path, nxt = int(m.group(1)), m.group(2), m.group(3)
        actor = ACTOR.get(host)
        if actor:
            req = role_request(path, True)
            seq.append(('User-Agent', actor, req))
            if req == 'Callback':
                for token_status in token_requests:   # back channel, from the Client's own log
                    seq.append(('Client', 'AS', 'TokenRequest'))
                    seq.append(('AS', 'Client', 'TokenResponse' if token_status == 200 else 'Error'))
            if status:
                seq.append((actor, 'User-Agent', role_response(req, status, nxt)))
        if nxt:
            host = nxt.split('/')[0]
    return seq


rows, mism = [], collections.Counter()
for run in runs:
    ref = reference(run)
    got = [(e['src'], e['dst'], e['label']) for e in
           map(json.loads, open(os.path.join(ROOT, 'runs', run['run'], 'events.jsonl')))]
    same_len = len(ref) == len(got)
    actors = sum(a[:2] == b[:2] for a, b in zip(ref, got))
    labels = sum(a == b for a, b in zip(ref, got))
    for a, b in zip(ref, got):
        if a != b:
            mism[f'{a[2]} -> {b[2]}' if a[:2] == b[:2] else f'{a} -> {b}'] += 1
    rows.append(dict(run=run['run'], scenario=run['scenario'], reference=len(ref), captured=len(got),
                     same_length=same_len, actors=actors, labels=labels,
                     alignment=[dict(reference=list(a) if a else None, captured=list(b) if b else None)
                                for a, b in itertools.zip_longest(ref, got)]))
json.dump(rows, open(os.path.join(HERE, f'fidelity-report{SUFFIX}.json'), 'w'), indent=1)

lines = ['# Capture fidelity of MSC Logger 2 on the live runs' + (' over HTTPS' if TLS else ''), '',
         '| Scenario | Runs | Reference messages per run | Captured events per run | Sender and receiver as reference | Protocol role as reference |',
         '|---|---|---|---|---|---|']
tot = collections.Counter()
for sc in dict.fromkeys(r['scenario'] for r in rows):
    rs = [r for r in rows if r['scenario'] == sc]
    ref = sum(r['reference'] for r in rs); got = sum(r['captured'] for r in rs)
    a = sum(r['actors'] for r in rs); l = sum(r['labels'] for r in rs)
    tot.update(ref=ref, got=got, a=a, l=l, n=len(rs))
    lines.append(f"| {sc} | {len(rs)} | {ref // len(rs)} | {got // len(rs)} | {a}/{ref} | {l}/{ref} |")
lines.append(f"| **All** | {tot['n']} | | | {tot['a']}/{tot['ref']} | {tot['l']}/{tot['ref']} |")
lines += ['', 'Disagreements (reference -> captured):', ''] + [f'- {k}: {v}' for k, v in mism.most_common()]
open(os.path.join(HERE, f'fidelity-results{SUFFIX}.md'), 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
