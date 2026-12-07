"""Scores dex-report.json against predictions.json (D1-D5 of ../README.md). Writes dex-results.md and dex-summary.json."""
import collections, json, os

HERE = os.path.dirname(os.path.abspath(__file__))
runs = json.load(open(os.path.join(HERE, 'dex-report.json')))
pred = json.load(open(os.path.join(HERE, 'predictions.json')))
FAULT = ('state-forged', 'state-removed')
P = [r for r in runs if f"{r['client']}/{r['scenario']}" in pred]
for r in runs:
    r['token'] = r['oracle']['token_requests'] > 0
S = dict(runs=len(runs), predicted_runs=len(P),
         D1=sum(r['token'] == pred[f"{r['client']}/{r['scenario']}"]['token_request'] for r in P),
         D2=sum(r['strict'] == pred[f"{r['client']}/{r['scenario']}"]['strict'] for r in P),
         D3=sum(r['relaxed'] == pred[f"{r['client']}/{r['scenario']}"]['relaxed'] for r in P),
         D3_conforming_clean=sum(not r['relaxed'] for r in P if r['scenario'] == 'conforming'),
         conforming=sum(r['scenario'] == 'conforming' for r in P),
         D4=sum(('constraint:C7' in r['strict']) == (r['scenario'] in FAULT and r['token']) for r in runs),
         D5=sum(('missing:T4' in r['strict']) == (not r['token']) for r in runs))
L = ['# Second prospective test: eleven unmodified Clients minus Gatekeeper, on Dex 2.41.1', '',
     f"{len(runs)} runs. Outcome: requests to the token endpoint of Dex in the independent capture (socat -v), with the status of each response.", '',
     '| Client | Scenario | Runs | Token requests (statuses) | Strict profile | Relaxed profile | As on Keycloak (strict) |', '|---|---|---|---|---|---|---|']
cells = collections.OrderedDict()
for r in runs:
    cells.setdefault((r['client'], r['scenario']), []).append(r)
for (c, s), rs in cells.items():
    col = lambda f: ' / '.join(sorted({f(r) for r in rs}))
    k = f'{c}/{s}'
    same = col(lambda r: 'yes' if k in pred and r['strict'] == pred[k]['strict'] else ('n/a' if k not in pred else 'no'))
    L.append(f"| {c} | {s} | {len(rs)} | {col(lambda r: str(r['oracle']['token_requests']) + ' (' + ','.join(str(x) for x in r['oracle']['token_statuses']) + ')')} | "
             f"{col(lambda r: ', '.join(r['strict']) or 'none')} | {col(lambda r: ', '.join(r['relaxed']) or 'none')} | {same} |")
L += ['', '| Prediction (fixed before the runs) | Runs in agreement |', '|---|---|',
      f"| D1: token request sent exactly as on Keycloak | {S['D1']}/{S['predicted_runs']} |",
      f"| D2: report with the strict profile equal to that on Keycloak | {S['D2']}/{S['predicted_runs']} |",
      f"| D3: report with the relaxed profile equal to that on Keycloak | {S['D3']}/{S['predicted_runs']} |",
      f"| D3, conforming logins without any deviation (relaxed profile) | {S['D3_conforming_clean']}/{S['conforming']} |",
      f"| D4: C7 iff a token request follows a forged or removed state | {S['D4']}/{S['runs']} |",
      f"| D5: T4 missing iff no token request | {S['D5']}/{S['runs']} |"]
json.dump(S, open(os.path.join(HERE, 'dex-summary.json'), 'w'), indent=1)
open(os.path.join(HERE, 'dex-results.md'), 'w').write('\n'.join(L) + '\n'); print('\n'.join(L))
