"""Writes unchanged-predictions.json (U1-U3 of ../README-unchanged-model.md) from the published reports only,
before MSC Checker is run with the unchanged models."""
import json, os

HERE = os.path.dirname(os.path.abspath(__file__))
SA = json.load(open(os.path.join(HERE, 'social-auth-report.json')))
AK = json.load(open(os.path.join(HERE, '..', '..', 'msc-drawer-conformance-authentik-saml', 'oracle-report.json')))
pred = {'social-auth/nonce': {}, 'social-auth/base': {}, 'authentik/saml': {}}
for r in SA:
    pub = set(r['checker'])
    pred['social-auth/nonce'][r['run']] = sorted(pub - {'constraint:C9', 'missing:T6'})
    pred['social-auth/base'][r['run']] = sorted(pub - {'constraint:C8', 'constraint:C9', 'missing:T6'})
for r in AK:
    pub = set(r['checker']) | {'field:T1.RelayState', 'field:T3.RelayState'}
    if r['scenario'] == 'conforming':
        pub.add('field:T2.RelayState')
    pred['authentik/saml'][r['run']] = sorted(pub)
json.dump(pred, open(os.path.join(HERE, 'unchanged-predictions.json'), 'w'), indent=1)
print({k: len(v) for k, v in pred.items()})
