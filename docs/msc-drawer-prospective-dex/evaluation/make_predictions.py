"""Writes predictions.json before any run on Dex: for each Client and scenario, what the frozen MSC Checker reported on
Keycloak 26 (strict and relaxed profile) and whether the Client sent a token request there. Reads only published results:
../../msc-drawer-standard-profile/standard-profile-report.json (the 220 recorded runs of the eleven Clients, both
profiles) and endpoint-list-report.json (Vouch Proxy with its longer Endpoint List, as configured here).
"""
import json, os

HERE = os.path.dirname(os.path.abspath(__file__))
SP = os.path.join(HERE, '..', '..', 'msc-drawer-standard-profile')
CLIENTS = ['oauth2-proxy', 'grafana', 'gitea', 'openid-client', 'passport-openidconnect', 'express-openid-connect',
           'hedgedoc', 'vouch-proxy', 'traefik-forward-auth']
runs = json.load(open(os.path.join(SP, 'standard-profile-report.json')))['runs']
runs = [r for r in runs if r['client'] != 'vouch-proxy'] + [r for r in json.load(open(os.path.join(SP, 'endpoint-list-report.json')))['runs']
                                                         if r['client'] == 'vouch-proxy']
pred = {}
for c in CLIENTS:
    for s in ('conforming', 'state-forged', 'state-removed', 'code-removed'):
        rs = [r for r in runs if r['client'] == c and r['scenario'] == s]
        assert len(rs) == 5, (c, s, len(rs))
        strict = {tuple(r['strict']) for r in rs}; relaxed = {tuple(r['standard']) for r in rs}
        token = {bool(r['idp_events']) for r in rs}
        assert len(strict) == len(relaxed) == len(token) == 1, (c, s)
        pred[f'{c}/{s}'] = dict(strict=list(strict.pop()), relaxed=list(relaxed.pop()), token_request=token.pop())
json.dump(pred, open(os.path.join(HERE, 'predictions.json'), 'w'), indent=1)
print(len(pred), 'cells')
