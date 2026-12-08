"""Replaces the private parameters of the suite's per-module generated JWKs (d, p, q, dp, dq, qi, k) in the
exported logs with "REDACTED"; all other content of the exports is kept as the suite returned it."""
import json, os, re, sys

# the same keys also appear inside strings (JSON serialized into a log message)
ESC = re.compile(r'("(?:d|p|q|dp|dq|qi|k)"\s*:\s*")[A-Za-z0-9_-]{16,}(")')

PRIV = {'d', 'p', 'q', 'dp', 'dq', 'qi', 'k'}


def walk(o):
    if isinstance(o, dict):
        if 'kty' in o:
            for k in PRIV & o.keys():
                o[k] = 'REDACTED'
        for v in o.values():
            walk(v)
        for key, v in o.items():
            if isinstance(v, str):
                o[key] = ESC.sub(r'\1REDACTED\2', v)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            if isinstance(v, str):
                o[i] = ESC.sub(r'\1REDACTED\2', v)
            else:
                walk(v)
    return o


root = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'results')
for dp, _, fs in os.walk(root):
    for f in fs:
        if f in ('log.json', 'info.json'):
            p = os.path.join(dp, f)
            json.dump(walk(json.load(open(p))), open(p, 'w'), indent=1)
