"""Drives one login like a browser on a Client that is an unmodified application or library. Prints status lines only.

Usage: app_flow.py --proxy URL --start URL --callback-path PATH [--tamper-state] [--drop-param NAME] [--header NAME=VALUE]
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
ap.add_argument('--set-state')   # replaces the callback state with a given (valid) value, keeping code and cookies
ap.add_argument('--set-code')    # replaces the callback code with a given (valid) value, keeping state and cookies
ap.add_argument('--capture-code', action='store_true')  # stop at the callback and print its code and state, without delivering it to the Client (the code is not redeemed)
ap.add_argument('--inject-code')  # authorization code injection: start the login, keep this session's own (valid) state, and deliver the callback with the given code without authenticating at the IdP
ap.add_argument('--deliver-callback')  # login CSRF: a fresh browser session opens the callback with the given query (code=...&state=...), without starting a login
ap.add_argument('--header', action='append', default=[])   # NAME=VALUE, added to the requests to the Client
ap.add_argument('--forward-uri', action='store_true')       # adds X-Forwarded-Uri, as a reverse proxy in front of the Client does
args = ap.parse_args()
s = requests.Session(); s.trust_env = False
EXTRA = dict(h.split('=', 1) for h in args.header)
if args.proxy:
    s.proxies = {'http': args.proxy}


def fetch(url, data=None):
    for c in s.cookies:          # cookies marked Secure are sent to http://localhost by browsers
        c.secure = False
    try:
        u = urllib.parse.urlparse(url); h = None
        if u.netloc == urllib.parse.urlparse(args.start).netloc:
            h = dict(EXTRA, **({'X-Forwarded-Uri': u.path + ('?' + u.query if u.query else '')} if args.forward_uri else {}))
        r = s.request('POST' if data is not None else 'GET', url, data=data, allow_redirects=False, timeout=30, headers=h)
        for sc in r.raw.headers.getlist('Set-Cookie'):   # browsers accept Domain=localhost, the cookie jar of Python does not
            if re.search(r';\s*Domain=localhost\s*(;|$)', sc, re.I):
                name, _, value = sc.split(';', 1)[0].partition('=')
                s.cookies.set(name.strip(), value.strip(), domain='localhost.local', path='/')
        return r.status_code, r.headers.get('Location'), r.text
    except requests.RequestException as e:
        return 0, None, f'connection failed ({type(e).__name__})'


seen_state = [None]


def follow(url, data=None, hops=10):
    for _ in range(hops):
        u = urllib.parse.urlparse(url)
        q = dict(urllib.parse.parse_qsl(u.query))
        if 'response_type' in q and 'state' in q:   # the authorization request to the IdP: remember this session's own state
            seen_state[0] = q['state']
        callback = u.path == args.callback_path and ('code' in q or 'state' in q)
        if callback and args.tamper_state:
            q['state'] = 'attacker-chosen-state'; print('  (state replaced in the callback)')
        if callback and args.set_state:
            q['state'] = args.set_state; print('  (state replaced with a provided valid value in the callback)')
        if callback and args.set_code:
            q['code'] = args.set_code; print('  (code replaced with a provided valid value in the callback)')
        if callback and args.capture_code:
            print('captured-code:', q.get('code', '')); print('captured-state:', q.get('state', ''))
            return 0, url, body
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


if args.deliver_callback:
    o = urllib.parse.urlparse(args.start)
    print('deliver a callback with a given code and state in a session that started no login')
    status, url, body = follow(f'{o.scheme}://{o.netloc}{args.callback_path}?{args.deliver_callback}')
    print('outcome:', status, urllib.parse.urlparse(url).path, re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', re.sub(r'<(script|style)\b.*?</\1>', ' ', body, flags=re.S)))[:100].strip())
    raise SystemExit(0)
print('start login')
status, url, body = follow(args.start)
if args.inject_code:
    st = seen_state[0] or ''
    o = urllib.parse.urlparse(args.start)
    cb = f'{o.scheme}://{o.netloc}{args.callback_path}?' + urllib.parse.urlencode({'code': args.inject_code, 'state': st})
    print('inject a provided authorization code at the callback, keeping this session\'s own state, without authenticating')
    status, url, body = follow(cb)
    print('outcome:', status, urllib.parse.urlparse(url).path, re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', re.sub(r'<(script|style)\b.*?</\1>', ' ', body, flags=re.S)))[:100].strip())
    raise SystemExit(0)
m = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]*)"', body) or re.search(r'<form[^>]*action="([^"]*)"[^>]*id="kc-form-login"', body)
if not m:
    print('outcome: no login form (', status, re.sub(r'<[^>]+>', ' ', body)[:120].strip(), ')')
    raise SystemExit(0)
print('submit credentials')
status, url, body = follow(html.unescape(m.group(1)), {'username': ENV['TEST_USER'], 'password': ENV['TEST_USER_PASSWORD'], 'credentialId': ''})
print('outcome:', status, urllib.parse.urlparse(url).path, re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', re.sub(r'<(script|style)\b.*?</\1>', ' ', body, flags=re.S)))[:100].strip())
