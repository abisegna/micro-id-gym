"""Runs inside a container on msc-bc-net: obtains alice's provider access token (direct grant to the given client at
msc-bc-kc3) and POSTs {"token": ...} to open-webui's token-exchange endpoint THROUGH the Logger proxy. Prints a JSON
line with the status and the token's azp/aud. Args: <client> <proxy host:port>."""
import json, sys, urllib.parse, urllib.request, base64
client, proxy = sys.argv[1], sys.argv[2]
PW = json.load(open('/pw.json'))
KC = 'http://msc-bc-kc3:8080/realms/owui/protocol/openid-connect/token'
OW = 'http://msc-bc-owui:8080/api/v1/auths/oauth/oidc/token/exchange'
d = urllib.parse.urlencode({'grant_type': 'password', 'client_id': client, 'client_secret': PW[client],
                            'username': 'alice', 'password': PW['alice'], 'scope': 'openid email profile'}).encode()
t = json.loads(urllib.request.urlopen(urllib.request.Request(KC, data=d, headers={'Content-Type': 'application/x-www-form-urlencoded'}), timeout=30).read())['access_token']
claims = json.loads(base64.urlsafe_b64decode(t.split('.')[1] + '=='))
op = urllib.request.build_opener(urllib.request.ProxyHandler({'http': 'http://' + proxy}))
req = urllib.request.Request(OW, data=json.dumps({'token': t}).encode(), headers={'Content-Type': 'application/json'})
try:
    r = op.open(req, timeout=30); st, body = r.status, r.read().decode()
except urllib.error.HTTPError as e:
    st, body = e.code, e.read().decode()
print(json.dumps({'client': client, 'azp': claims.get('azp'), 'aud': claims.get('aud'), 'status': st,
                  'session': '"id"' in body and st == 200, 'error': (json.loads(body).get('detail') if body.startswith('{') and st != 200 else None)}))
