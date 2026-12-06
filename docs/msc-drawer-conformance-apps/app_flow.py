"""Drives one login like a browser on a Client that is an unmodified application or library. Prints status lines only.

Usage: app_flow.py --proxy URL --start URL --callback-path PATH [--tamper-state] [--drop-param NAME]
  --tamper-state     replaces the state in the callback before it reaches the Client
  --drop-param NAME  removes the parameter NAME (state or code) from the callback
"""
import argparse, html, os, re, urllib.parse
import requests

HERE = os.path.dirname(os.path.abspath(__file__))
ENV = dict(l.strip().split('=', 1) for l in open(os.path.join(HERE, '..', 'msc-drawer-conformance-keycloak', '.env'))
           if '=' in l and not l.startswith('#'))
ap = argparse.ArgumentParser()
ap.add_argument('--proxy'); ap.add_argument('--start'); ap.add_argument('--callback-path')
ap.add_argument('--tamper-state', action='store_true'); ap.add_argument('--drop-param')
args = ap.parse_args()
s = requests.Session(); s.trust_env = False
if args.proxy:
    s.proxies = {'http': args.proxy}


def fetch(url, data=None):
    for c in s.cookies:          # cookies marked Secure are sent to http://localhost by browsers
        c.secure = False
    try:
        r = s.request('POST' if data is not None else 'GET', url, data=data, allow_redirects=False, timeout=30)
        return r.status_code, r.headers.get('Location'), r.text
    except requests.RequestException as e:
        return 0, None, f'connection failed ({type(e).__name__})'


def follow(url, data=None, hops=10):
    for _ in range(hops):
        u = urllib.parse.urlparse(url)
        q = dict(urllib.parse.parse_qsl(u.query))
        callback = u.path == args.callback_path and ('code' in q or 'state' in q)
        if callback and args.tamper_state:
            q['state'] = 'attacker-chosen-state'; print('  (state replaced in the callback)')
        if callback and args.drop_param:
            q.pop(args.drop_param, None); print(f'  ({args.drop_param} removed from the callback)')
        if callback:
            url = u._replace(query=urllib.parse.urlencode(q)).geturl()
        status, loc, body = fetch(url, data)
        data = None
        print(('callback: ' if callback else '  ') + f'{status} {u.path}' + (f' -> {urllib.parse.urlparse(loc).path}' if loc else ''))
        if not loc:
            return status, url, body
        url = urllib.parse.urljoin(url, loc)
    return status, url, body


print('start login')
status, url, body = follow(args.start)
m = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]*)"', body) or re.search(r'<form[^>]*action="([^"]*)"[^>]*id="kc-form-login"', body)
if not m:
    print('outcome: no login form (', status, re.sub(r'<[^>]+>', ' ', body)[:120].strip(), ')')
    raise SystemExit(0)
print('submit credentials')
status, url, body = follow(html.unescape(m.group(1)), {'username': ENV['TEST_USER'], 'password': ENV['TEST_USER_PASSWORD'], 'credentialId': ''})
print('outcome:', status, urllib.parse.urlparse(url).path, re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', re.sub(r'<(script|style)\b.*?</\1>', ' ', body, flags=re.S)))[:100].strip())
