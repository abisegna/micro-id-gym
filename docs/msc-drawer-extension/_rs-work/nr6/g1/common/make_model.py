#!/usr/bin/env python3
"""Instance of the shipped reference model (config/reference-token-presentation.json at HEAD) for the group: only the
deployment values are set (consumer, path, audience, issuer, accepted kind). usage: make_model.py <reference> <out>"""
import json, sys
m = json.load(open(sys.argv[1]))
m['presentation'].update({'to': 'RS', 'paths': ['/api/private'], 'acceptedKinds': ['access']})
for c in m['constraints']:
    if c['id'] == 'R1': c['values'] = ['https://api.nr6g1.test']
    if c['id'] == 'R2': c['values'] = ['https://nr6g1.auth0.test/']
json.dump(m, open(sys.argv[2], 'w'), indent=1)
