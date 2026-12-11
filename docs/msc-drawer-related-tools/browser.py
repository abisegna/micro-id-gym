"""Browser for the related-tool runs: logs in at a Client with a given Keycloak account, through a given proxy, and then
makes the request a frontend makes to show the account (the page MoScan inspects to tell whose account is logged in).
Modes: plain (GET start), nextauth (CSRF token + POST sign-in, then /api/auth/session), and the follow-up 'after':
  fastapi-users  the callback returns a bearer token in JSON: GET /me with it
  feathers       the token is in the fragment of /done: POST /authentication (strategy jwt), as the Feathers client does
  mattermost     the session cookie is set by the callback: GET /api/v4/users/me, as the web app does
Usage: browser.py --proxy URL --start URL --user U --password P [--mode plain|nextauth] [--after none|fastapi-users|feathers|mattermost]"""
import argparse, html, re, urllib.parse
import requests
ap = argparse.ArgumentParser()
for a in ('--proxy', '--start', '--user', '--password'): ap.add_argument(a)
ap.add_argument('--mode', default='plain'); ap.add_argument('--after', default='none')
A = ap.parse_args()
s = requests.Session(); s.proxies = {'http': A.proxy}
o = urllib.parse.urlparse(A.start); APP = f'{o.scheme}://{o.netloc}'

def req(url, data=None, **kw):
    for c in s.cookies: c.secure = False
    return s.request('POST' if (data is not None or 'json' in kw) else 'GET', url, data=data, allow_redirects=False, timeout=30, **kw)

def follow(url, data=None, hops=12):
    r = None
    for _ in range(hops):
        r = req(url, data); data = None
        loc = r.headers.get('Location'); print(f'  {r.status_code} {urllib.parse.urlparse(url).path}')
        if not loc: return r, url
        url = urllib.parse.urljoin(url, loc)
    return r, url

def text(r): return re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', re.sub(r'<(script|style)\b.*?</\1>', ' ', r.text, flags=re.S)))[:160].strip()

if A.mode == 'nextauth':
    tok = req(APP + '/api/auth/csrf').json()['csrfToken']
    start = req(APP + '/api/auth/signin/kc-a', {'csrfToken': tok, 'callbackUrl': APP + '/'}).headers['Location']
else:
    start = A.start
r, url = follow(start)
m = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]*)"', r.text)
if not m:
    print('outcome: no login form', r.status_code, text(r)); raise SystemExit(0)
r, url = follow(html.unescape(m.group(1)), {'username': A.user, 'password': A.password, 'credentialId': ''})
print('page:', r.status_code, urllib.parse.urlparse(url).path, text(r))
if A.mode == 'nextauth':
    r = req(APP + '/api/auth/session'); print('session:', r.status_code, r.text[:160])
elif A.after == 'fastapi-users':
    try: t = r.json().get('access_token')
    except Exception: t = None
    if t: r = req(APP + '/me', headers={'Authorization': 'Bearer ' + t}); print('me:', r.status_code, r.text[:160])
elif A.after == 'feathers':
    frag = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(url).fragment))
    if frag.get('access_token'):
        r = req(APP + '/authentication', json={'strategy': 'jwt', 'accessToken': frag['access_token']}); print('authentication:', r.status_code, r.text[:200])
elif A.after == 'mattermost':
    r = req(APP + '/api/v4/users/me', headers={'X-Requested-With': 'XMLHttpRequest'}); print('me:', r.status_code, r.text[:200])
