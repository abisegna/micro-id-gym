"""Browser for Vikunja's single-page frontend, emulating its OIDC steps (frontend/src/helpers/redirectToProvider.ts and
stores/auth.ts, v2.3.0): it opens the authorization URL that the frontend builds (random state kept in the browser),
logs in at Keycloak, opens the callback page /auth/openid/<key>?code&state, checks the state as the page does, posts the
code to /api/v1/auth/openid/<key>/callback, and, with the returned token, opens /api/v1/user (the first request the
frontend makes after the login). Also: register USER EMAIL PASSWORD (a local account, outside the capture).
Usage: browser.py [--proxy URL] login KC_USER KC_PASSWORD | register USER EMAIL PASSWORD"""
import html, json, re, secrets, sys, urllib.parse
import requests
a = sys.argv[1:]; s = requests.Session()
if a[0] == '--proxy': s.proxies = {'http': a[1]}; a = a[2:]
APP, KEY = 'http://localhost:5090', 'keycloak'

def get(url, data=None, json_body=None, headers=None):
    for c in s.cookies: c.secure = False
    r = s.request('POST' if (data is not None or json_body is not None) else 'GET', url, data=data, json=json_body, headers=headers, allow_redirects=False, timeout=30)
    print(f'  {r.status_code} {urllib.parse.urlparse(url).path}'); return r

if a[0] == 'register':
    r = requests.post(APP + '/api/v1/register', json={'username': a[1], 'email': a[2], 'password': a[3]}, timeout=30)
    print('register:', r.status_code, r.text[:120]); raise SystemExit(0)
info = requests.get(APP + '/api/v1/info', timeout=30).json()          # the frontend's configuration request
p = [x for x in info['auth']['openid_connect']['providers'] if x['key'] == KEY][0]
redirect = f'{APP}/auth/openid/{KEY}'; state = secrets.token_urlsafe(18)
url = f"{p['auth_url']}?client_id={p['client_id']}&redirect_uri={redirect}&response_type=code&scope={p.get('scope') or 'openid email profile'}&state={state}"
r = get(url)
m = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]*)"', r.text)
r = get(html.unescape(m.group(1)), {'username': a[1], 'password': a[2], 'credentialId': ''})
loc = r.headers.get('Location', '')
q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(loc).query))
get(loc)                                                               # the callback page
if q.get('state') != state: print('outcome: state mismatch (the page stops)'); raise SystemExit(0)
r = get(f'{APP}/api/v1/auth/openid/{KEY}/callback', json_body={'code': q.get('code', ''), 'redirect_url': redirect})
tok = (r.json() if r.headers.get('content-type', '').startswith('application/json') else {}).get('token')
if not tok: print('outcome:', r.status_code, 'no session', r.text[:120]); raise SystemExit(0)
u = get(APP + '/api/v1/user', headers={'Authorization': 'Bearer ' + tok})
print('outcome:', u.status_code, 'logged in as', u.json().get('username'), u.json().get('email', ''))
