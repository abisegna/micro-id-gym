"""Drives one login like a browser, with the user behaviours of the legitimate variants. Prints status lines only.

Usage: variant_flow.py --proxy URL [--wrong-password-first] [--consent] [--twice] [--abandon-first] [--reload-login]
                       [--logout]
A page that submits the authorization response with a form (response_mode=form_post) is submitted as a browser would.
"""
import argparse, html, os, re, urllib.parse
import requests

HERE = os.path.dirname(os.path.abspath(__file__))
ENV = dict(l.strip().split('=', 1) for l in open(os.path.join(HERE, '..', 'msc-drawer-conformance-keycloak', '.env'))
           if '=' in l and not l.startswith('#'))
ap = argparse.ArgumentParser()
ap.add_argument('--proxy')
for f in ('wrong-password-first', 'consent', 'twice', 'abandon-first', 'reload-login', 'logout'):
    ap.add_argument('--' + f, action='store_true')
args = ap.parse_args()
RP = 'http://localhost:5050'
s = requests.Session()
s.trust_env = False
if args.proxy:
    s.proxies = {'http': args.proxy}


def fetch(url, data=None):
    for c in s.cookies:          # Keycloak marks its cookies Secure; browsers send them to http://localhost
        c.secure = False
    r = s.request('POST' if data is not None else 'GET', url, data=data, allow_redirects=False, timeout=20)
    return r.status_code, r.headers.get('Location'), r.text


def follow(url, data=None, hops=8):
    for _ in range(hops):
        status, loc, body = fetch(url, data)
        data = None
        print(f'  {status} {urllib.parse.urlparse(url).path}' + (f' -> {urllib.parse.urlparse(loc).path}' if loc else ''))
        if not loc:
            return status, url, body
        url = urllib.parse.urljoin(url, loc)
    return status, url, body


def form(body, marker, base):
    """Action and hidden fields of the first form whose tag contains the marker."""
    for m in re.finditer(r'<form\b([^>]*)>(.*?)</form>', body, re.S | re.I):
        tag = html.unescape(m.group(1))
        a = re.search(r'action="([^"]*)"', tag, re.I)
        if marker in tag and a:
            fields = {html.unescape(n): html.unescape(v) for n, v in
                      re.findall(r'<input[^>]*type="hidden"[^>]*name="([^"]*)"[^>]*value="([^"]*)"', m.group(2), re.I)}
            return urllib.parse.urljoin(base, a.group(1)), fields
    return None, {}


def finish(status, url, body):
    """Consent screen and form_post page, if any, then the final page."""
    if args.consent:
        action, fields = form(body, 'login-actions/consent', url)
        if action:
            print('approve consent')
            status, url, body = follow(action, dict(fields, accept='Yes'))
    action, fields = form(body, RP + '/cb', url)
    if action:
        print('submit the form of the authorization response')
        status, url, body = follow(action, fields)
    print('outcome:', status, re.sub(r'<[^>]+>', ' ', body)[:120].strip())


def credentials(body, password):
    action, _ = form(body, 'kc-form-login', RP)
    return follow(action, {'username': ENV['TEST_USER'], 'password': password, 'credentialId': ''})


def login():
    print('start login')
    status, url, body = follow(RP + '/login')
    if args.abandon_first:
        print('login abandoned; start again')
        status, url, body = follow(RP + '/login')
    if args.reload_login:
        print('reload the login page')
        status, url, body = follow(url)
    if 'kc-form-login' not in body:
        return finish(status, url, body)          # session already open at the IdP
    if args.wrong_password_first:
        print('submit wrong password')
        status, url, body = credentials(body, 'not-the-password')
    print('submit credentials')
    finish(*credentials(body, ENV['TEST_USER_PASSWORD']))


login()
if args.twice:
    login()
if args.logout:
    print('logout')
    status, url, body = follow(RP + '/logout')
    print('outcome:', status, re.sub(r'<[^>]+>', ' ', body)[:120].strip())
