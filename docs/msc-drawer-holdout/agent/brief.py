"""Short view of a trace for the manual annotation: label and the values that the constraints compare (tail only)."""
import json, sys
for i, e in enumerate(map(json.loads, open(sys.argv[1])), 1):
    m = e.get('metadata', {})
    v = {k: str(m[k]['value'])[-12:] for k in ('response_type', 'client_id', 'state', 'code', 'redirect_uri', 'scope', 'nonce', 'grant_type', 'token_type', 'error') if k in m}
    p = [k for k in ('Authorization', 'access_token', 'id_token', 'Pragma') if k in m]
    print(i, e['src'], '->', e['dst'], e['label'], e.get('http', '')[:45], v, p, e['anomalies'] if e.get('anomalous') else '')
