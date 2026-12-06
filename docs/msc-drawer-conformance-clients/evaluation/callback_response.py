"""Does the browser traffic tell whether the Client sent a token request, beyond the report of MSC Checker?

For each run with a third-party Client, the script takes the response of the Client to the callback as the browser
sees it (status code and, for a redirection, its target path) and compares it with the token request recorded in the
log of the Client. The rule is fixed here, before looking at the Dex runs: the response to the callback determines
the outcome if all the runs of the same Client with the same response agree on the token request.

Usage: python3 evaluation/callback_response.py         (IDP=dex for the runs on Dex; after clients_eval.py)
Writes evaluation/callback-response[-dex].md and .json.
"""
import collections, json, os

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
IDP = os.environ.get('IDP', 'keycloak')
RUNS, OUT, SFX = ('runs-dex', 'clients-dex', '-dex') if IDP == 'dex' else ('runs', 'clients', '')
runs = json.load(open(os.path.join(HERE, OUT + '-report.json')))
rows, groups = [], collections.defaultdict(list)
for r in runs:
    ev = [json.loads(l) for l in open(os.path.join(ROOT, RUNS, r['run'], 'events.jsonl')) if l.strip()]
    cb = [e for e in ev if e['label'] == 'Callback']
    resp = [e for e in ev if cb and e.get('inResponseTo') == cb[-1].get('exchange')]
    answer = resp[0]['http'].split('?')[0] if resp else 'no response'
    client = next(c for c in ('authlib', 'requests-oauthlib', 'mozilla-django-oidc') if r['scenario'].startswith(c))
    row = dict(run=r['run'], scenario=r['scenario'], client=client, answer=answer,
               token_request=bool(r['oracle']['token_requests']))
    rows.append(row); groups[(client, answer)].append(row)
lines = ['# Response of the Client to the callback and token request (' + IDP + ')', '',
         '| Client | Response to the callback | Runs | with a token request | without | Scenarios |', '|---|---|---|---|---|---|']
determined = 0
for (client, answer), g in sorted(groups.items()):
    yes = sum(x['token_request'] for x in g)
    determined += len(g) if yes in (0, len(g)) else 0
    lines.append(f"| {client} | {answer} | {len(g)} | {yes} | {len(g) - yes} | {'; '.join(sorted({x['scenario'] for x in g}))} |")
by_answer = collections.defaultdict(set)
for (client, answer), g in groups.items():
    by_answer[answer] |= {x['token_request'] for x in g}
mixed = sorted(a for a, s in by_answer.items() if len(s) > 1)
lines += ['', f"- Within each Client, the response to the callback determines the token request in {determined}/{len(rows)} runs.",
          '- Responses that mean opposite outcomes for different Clients: ' + (', '.join(mixed) or 'none') + '.']
json.dump(rows, open(os.path.join(HERE, f'callback-response{SFX}.json'), 'w'), indent=1)
open(os.path.join(HERE, f'callback-response{SFX}.md'), 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
