"""Phase 3: results table from results/runs.json (written by measure_eval.py --check) and the trial logins.

Writes results/results.md and results/results.json. Nothing is run; MSC Checker output is read as recorded.
"""
import json, os, re, sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DOCS = os.path.dirname(ROOT)
TAG = sys.argv[sys.argv.index('--rerun-tag') + 1] if '--rerun-tag' in sys.argv else ''
data = json.load(open(os.path.join(ROOT, 'results', f"runs{('-' + TAG) if TAG else ''}.json")))
rows = data['rows']
index = {l.split(',')[7]: l.split(',') for l in open(os.path.join(ROOT, 'clients-index.csv')).read().splitlines()[1:]}
FAULT = ('state-forged', 'state-removed')


def idp_outcome(rs):
    """Outcome of the token request in the IdP log over the runs of one scenario."""
    c = Counter('accepted' if 'CODE_TO_TOKEN' in r['idp_events'] else 'rejected by the IdP' if r['idp_events'] else 'none' for r in rs)
    if len(c) == 1:
        return next(iter(c))
    return ', '.join(f'{k} {v}/{len(rs)}' for k, v in sorted(c.items()))


def token_request(rs):
    """yes / no / mixed: did a token request reach the IdP (accepted or rejected)."""
    c = Counter(bool(r['idp_events']) for r in rs)
    return 'yes' if c == Counter({True: len(rs)}) else 'no' if c == Counter({False: len(rs)}) else f'{c[True]}/{len(rs)}'


def params(slug, rs):
    ap = set()
    for r in rs:
        ap |= set(r.get('authorization_request_params') or [])
    par = None
    if 'request_uri' in ap:        # PAR: the parameters are in the back-channel request recorded by MSC Logger
        for l in open(os.path.join(ROOT, 'runs' + ('-' + TAG if TAG else ''), rs[0]['run'], 'events.jsonl')):
            e = json.loads(l)
            if '/ext/par/request' in (e.get('http') or '') and e.get('metadata'):
                par = set(e['metadata']); break
    p = par if par is not None else ap
    pk = 'code_challenge' in p if par is None else 'not recorded (PAR)'
    return ('yes' if 'state' in p else 'no'), ('yes' if 'nonce' in p else 'no'), ('yes' if pk is True else 'no' if pk is False else pk), par is not None


def creds(rs):
    for l in open(os.path.join(ROOT, 'runs' + ('-' + TAG if TAG else ''), rs[0]['run'], 'events.jsonl')):
        e = json.loads(l)
        if e.get('label') == 'TokenRequest':
            m = e.get('metadata') or {}
            h = 'Authorization' in m and m['Authorization'].get('location') == 'header'
            return 'Authorization header' if h else 'no Authorization header (body)'   # MSC Logger does not record client_secret
    return 'no token request'


clients = {}
for r in rows:
    clients.setdefault(r['client'], []).append(r)
preds = {}
for l in open(os.path.join(ROOT, 'PREDICTIONS.md')):
    m = re.match(r'\| (\d+) \| .*? \| `([^`]+)` \| (.+?) \|', l)
    if m:
        preds[m.group(2)] = m.group(3)

out = []
for slug, rs in clients.items():
    c = json.load(open(os.path.join(ROOT, 'clients', slug, 'client.json')))
    by = {s: [r for r in rs if r['scenario'] == s] for s in ('conforming', 'state-forged', 'state-removed', 'code-removed')}
    st, no, pk, par = params(slug, by['conforming'])
    conf = by['conforming']
    lc = Counter(r['login_completed'] for r in conf)
    row = dict(selection=c['selection'], client=c['name'], slug=slug, type=c['type'], version=index[slug][4] if slug in index else '',
               state=st, nonce=no, pkce=pk, par=par, credentials=creds(conf),
               forged_token_request=token_request(by['state-forged']), forged_idp=idp_outcome(by['state-forged']),
               removed_token_request=token_request(by['state-removed']), removed_idp=idp_outcome(by['state-removed']),
               c7_forged=sum('constraint:C7' in r['strict'] for r in by['state-forged']),
               c7_removed=sum('constraint:C7' in r['strict'] for r in by['state-removed']),
               login_completed=('yes' if lc == Counter({True: len(conf)}) else 'no' if lc == Counter({False: len(conf)}) else 'not determined' if None in lc else f'{lc[True]}/{len(conf)}'),
               forged_login_completed=sum(bool(r['login_completed']) for r in by['state-forged']),
               removed_login_completed=sum(bool(r['login_completed']) for r in by['state-removed']),
               conforming_strict=sorted({x for r in conf for x in r['strict']}),
               conforming_relaxed=sorted({x for r in conf for x in r['relaxed']}),
               H1=sum(bool(r['H1']) for r in conf), H2=sum(r['H2'] for r in rs), H3=sum(r['H3'] for r in rs), runs=len(rs),
               prediction=preds.get(slug, ''))
    tr = row['forged_token_request'] == 'yes' or row['removed_token_request'] == 'yes'
    row['prediction_held'] = (row['prediction'] == 'token request expected') == tr if row['forged_token_request'] in ('yes', 'no') and row['removed_token_request'] in ('yes', 'no') else None
    out.append(row)
out.sort(key=lambda r: r['selection'])
json.dump(out, open(os.path.join(ROOT, 'results', f"results{('-' + TAG) if TAG else ''}.json"), 'w'), indent=1)

N = len(out)
yes = lambda k: sum(r[k] == 'yes' for r in out)
L = [f'# Results{(" (rerun " + TAG + ")") if TAG else ""}: {N} new Clients, 4 scenarios x 5 runs', '',
     f"{sum(r['runs'] for r in out)} runs. MSC Checker jar SHA-256 `{data['frozen']['sha256']['frozen/msc-logger-2.jar'][:16]}…`, unchanged. "
     'Token request = a code-to-token event of the Client in the Keycloak event log (accepted, or rejected by the IdP).', '',
     '| # | Client | Type | Version | state / nonce / PKCE sent | Client credentials | Token request after forged state | after removed state | C7 reported (forged / removed, of 5) | Conforming login completed | Conforming login: strict profile | relaxed profile |',
     '|---|---|---|---|---|---|---|---|---|---|---|---|']
for r in out:
    L.append(f"| {r['selection']} | {r['client']} | {r['type']} | {r['version']} | {r['state']} / {r['nonce']} / {r['pkce']}{' (PAR)' if r['par'] else ''} | {r['credentials']} | "
             f"{r['forged_token_request']} ({r['forged_idp']}) | {r['removed_token_request']} ({r['removed_idp']}) | {r['c7_forged']} / {r['c7_removed']} | {r['login_completed']} | "
             f"{', '.join(r['conforming_strict']) or 'none'} | {', '.join(r['conforming_relaxed']) or 'none'} |")
tok = [r for r in out if r['forged_token_request'] != 'no' or r['removed_token_request'] != 'no']
held = [r for r in out if r['prediction_held']]
L += ['', '## Counts (new Clients)', '',
      f"- Token request after a forged state: {yes('forged_token_request')}/{N}; after a removed state: {yes('removed_token_request')}/{N}; after either: {len(tok)}/{N}.",
      f"- Of these, accepted by the IdP after a forged state: {sum(r['forged_idp'] == 'accepted' for r in out)}/{N}; after a removed state: {sum(r['removed_idp'] == 'accepted' for r in out)}/{N}.",
      f"- Login completed after a forged state (at least one run): {sum(r['forged_login_completed'] > 0 for r in out)}/{N}; after a removed state: {sum(r['removed_login_completed'] > 0 for r in out)}/{N}.",
      f"- Sends state: {yes('state')}/{N}; nonce: {yes('nonce')}/{N}; PKCE: {yes('pkce')}/{N} (PAR Clients: {sum(r['par'] for r in out)}, PKCE not recorded).",
      f"- Conforming login completed: {yes('login_completed')}/{N}.",
      f"- Predictions that held: {len(held)}/{N}.",
      f"- H1 (no deviation in a conforming login, strict profile): {sum(r['H1'] for r in out)}/{5 * N} runs; Clients with no item in any conforming run: strict {sum(not r['conforming_strict'] for r in out)}/{N}, relaxed {sum(not r['conforming_relaxed'] for r in out)}/{N}.",
      f"- H2: {sum(r['H2'] for r in out)}/{sum(r['runs'] for r in out)} runs. H3: {sum(r['H3'] for r in out)}/{sum(r['runs'] for r in out)} runs."]
L += ['', 'Clients with a token request after a forged or removed state:', '']
L += [f"- {r['selection']} {r['client']} ({r['version']}): forged {r['forged_token_request']} ({r['forged_idp']}), removed {r['removed_token_request']} ({r['removed_idp']}); prediction: {r['prediction']}; login completed after forged state in {r['forged_login_completed']}/5 runs, after removed state in {r['removed_login_completed']}/5." for r in tok] or ['- none']
L += ['', 'Predictions that did not hold:', ''] + ([f"- {r['selection']} {r['client']}: predicted {r['prediction']}" for r in out if r['prediction_held'] is False] or ['- none'])
open(os.path.join(ROOT, 'results', f"results{('-' + TAG) if TAG else ''}.md"), 'w').write('\n'.join(L) + '\n')
print('\n'.join(L[-25:]))
