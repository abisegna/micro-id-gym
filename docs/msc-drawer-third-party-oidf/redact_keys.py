"""Replaces the private parameters of the suite's per-module generated JWKs (d, p, q, dp, dq, qi, k) in the
exported logs with "REDACTED"; all other content of the exports is kept as the suite returned it."""
import json, os, sys

PRIV = {'d', 'p', 'q', 'dp', 'dq', 'qi', 'k'}


def walk(o):
    if isinstance(o, dict):
        if 'kty' in o:
            for k in PRIV & o.keys():
                o[k] = 'REDACTED'
        for v in o.values():
            walk(v)
    elif isinstance(o, list):
        for v in o:
            walk(v)
    return o


root = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'results')
for dp, _, fs in os.walk(root):
    for f in fs:
        if f in ('log.json', 'info.json'):
            p = os.path.join(dp, f)
            json.dump(walk(json.load(open(p))), open(p, 'w'), indent=1)
