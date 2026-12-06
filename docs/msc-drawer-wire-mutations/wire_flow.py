"""Drives one login like a browser and applies the mutation operators that concern the requests of the browser.

Usage: wire_flow.py --proxy URL [--mut OPERATOR]
Operators handled here: delete-T1, delete-T3, replay-T3, tamper-T1-redirect, tamper-T1-response_type, drop-T1-state,
tamper-T3-state, tamper-T3-code. The others are applied by wire_addon.py. Prints status lines only.
"""
import argparse, html, os, re, urllib.parse
import requests

HERE = os.path.dirname(os.path.abspath(__file__))
ENV = dict(l.strip().split('=', 1) for l in open(os.path.join(HERE, '..', 'msc-drawer-conformance-keycloak', '.env'))
           if '=' in l and not l.startswith('#'))
ap = argparse.ArgumentParser()
ap.add_argument('--proxy'); ap.add_argument('--mut', default='none')
args = ap.parse_args()
RP = 'http://localhost:5050'
s = requests.Session(); s.trust_env = False
if args.proxy:
    s.proxies = {'http': args.proxy}


def edit(url, **changes):
    """The URL with the given query parameters replaced (value) or removed (None)."""
    u = urllib.parse.urlparse(url)
    q = dict(urllib.parse.parse_qsl(u.query))
    for k, v in changes.items():
        if v is None:
            q.pop(k, None)
        else:
            q[k] = v
    return u._replace(query=urllib.parse.urlencode(q)).geturl()


T1 = {'tamper-T1-redirect': dict(redirect_uri='http://attacker.localhost:6060/cb'),
      'tamper-T1-response_type': dict(response_type='token'), 'drop-T1-state': dict(state=None)}
T3 = {'tamper-T3-state': dict(state='attacker-state'), 'tamper-T3-code': dict(code='injected-code')}


def fetch(url, data=None):
    for c in s.cookies:
        c.secure = False
    try:
        r = s.request('POST' if data is not None else 'GET', url, data=data, allow_redirects=False, timeout=20)
        return r.status_code, r.headers.get('Location'), r.text
    except requests.RequestException as e:
        return 0, None, f'connection failed ({type(e).__name__})'


def follow(url, data=None, hops=8):
    for _ in range(hops):
        path = urllib.parse.urlparse(url).path
        if path.endswith('/protocol/openid-connect/auth') and data is None:
            if args.mut == 'delete-T1':
                print('  (authorization request not sent)'); return 0, url, ''
            if args.mut in T1:
                url = edit(url, **T1[args.mut]); print(f'  ({args.mut} applied to the authorization request)')
        if path == '/cb':
            if args.mut == 'delete-T3':
                print('  (callback not sent)'); return 0, url, ''
            if args.mut in T3:
                url = edit(url, **T3[args.mut]); print(f'  ({args.mut} applied to the callback)')
        status, loc, body = fetch(url, data)
        data = None
        print(f'  {status} {path}' + (f' -> {urllib.parse.urlparse(loc).netloc}{urllib.parse.urlparse(loc).path}' if loc else ''))
        if path == '/cb' and args.mut == 'replay-T3':
            status2, _, _ = fetch(url)
            print(f'  {status2} {path} (callback sent again)')
        if not loc:
            return status, url, body
        url = urllib.parse.urljoin(url, loc)
    return status, url, body


print('start login')
status, url, body = follow(RP + '/login')
m = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]*)"', body) or re.search(r'<form[^>]*action="([^"]*)"[^>]*id="kc-form-login"', body)
if not m:
    print('outcome: no login form (', status, re.sub(r'<[^>]+>', ' ', body)[:120].strip(), ')')
    raise SystemExit(0)
print('submit credentials')
status, url, body = follow(html.unescape(m.group(1)), {'username': ENV['TEST_USER'], 'password': ENV['TEST_USER_PASSWORD'], 'credentialId': ''})
print('outcome:', status, re.sub(r'<[^>]+>', ' ', body)[:120].strip())
