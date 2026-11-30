"""Prints a trace message by message, for the manual annotation (does not run the checker)."""
import json, sys

KEYS = ['response_type', 'client_id', 'redirect_uri', 'scope', 'state', 'nonce', 'code', 'grant_type', 'error',
        'token_type', 'Cache-Control', 'Pragma']
PRESENT = ['Authorization', 'client_secret', 'access_token', 'id_token']
for i, l in enumerate(open(sys.argv[1]), 1):
    e = json.loads(l)
    md = e.get('metadata', {})
    vals = {k: str(md[k]['value'])[:28] for k in KEYS if k in md}
    pres = [k for k in PRESENT if k in md]
    print(f"{i:2}. {e['src']:>10}->{e['dst']:<10} {e['label']:<13} {e.get('http', '')[:52]:<52} {vals} {pres}"
          + (f" ANOM:{e['anomalies']}" if e.get('anomalous') else ''))
