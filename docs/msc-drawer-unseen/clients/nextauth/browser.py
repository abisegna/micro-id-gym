"""Browser for next-auth v4 (sign-in is a POST with the CSRF token of /api/auth/csrf), reusing the Keycloak login of
app_flow.py. Modes:
  conforming PROVIDER          sign in with PROVIDER and complete the login at Keycloak
  start PROVIDER JAR           sign in with PROVIDER, open the authorization request (login page), stop; print the state
  deliver CALLBACK_QUERY_PATH JAR   open the given callback path?query with the cookies saved by 'start'
Usage: browser.py [--proxy URL] MODE ..."""
import html, os, pickle, re, sys, urllib.parse
import requests
ENV = dict(l.strip().split('=', 1) for l in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..',
           'msc-drawer-conformance-keycloak', '.env')) if '=' in l and not l.startswith('#'))
args = sys.argv[1:]; s = requests.Session()
if args[0] == '--proxy': s.proxies = {'http': args[1]}; args = args[2:]
APP = 'http://localhost:5050'

def follow(url, data=None, hops=12):
    for _ in range(hops):
        for c in s.cookies: c.secure = False      # browsers send Secure cookies to http://localhost (as app_flow.py)
        r = s.request('POST' if data is not None else 'GET', url, data=data, allow_redirects=False, timeout=30)
        data = None; loc = r.headers.get('Location')
        print(f'  {r.status_code} {urllib.parse.urlparse(url).path}' + (f' -> {urllib.parse.urlparse(loc).path}' if loc else ''))
        if not loc: return r, url
        url = urllib.parse.urljoin(url, loc)
    return r, url

def signin(provider):
    tok = s.get(APP + '/api/auth/csrf', timeout=30).json()['csrfToken']
    r = s.post(f'{APP}/api/auth/signin/{provider}', data={'csrfToken': tok, 'callbackUrl': APP + '/'}, allow_redirects=False, timeout=30)
    return r.headers['Location']

def text(r): return re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', re.sub(r'<(script|style)\b.*?</\1>', ' ', r.text, flags=re.S)))[:100].strip()

def logged_in():      # read outside the capture
    o = requests.Session(); o.cookies.update(s.cookies)
    return bool(o.get(APP + '/api/auth/session', timeout=30).json())

mode = args[0]
if mode == 'conforming':
    auth = signin(args[1]); r, url = follow(auth)
    m = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]*)"', r.text)
    r, url = follow(html.unescape(m.group(1)), {'username': ENV['TEST_USER'], 'password': ENV['TEST_USER_PASSWORD'], 'credentialId': ''})
    print('outcome:', r.status_code, urllib.parse.urlparse(url).path, 'logged in' if logged_in() else 'not logged in')
elif mode == 'start':
    auth = signin(args[1]); r, url = follow(auth)
    print('state:', dict(urllib.parse.parse_qsl(urllib.parse.urlparse(auth).query))['state'])
    pickle.dump(s.cookies, open(args[2], 'wb'))
elif mode == 'deliver':
    s.cookies.update(pickle.load(open(args[2], 'rb')))
    r, url = follow(APP + args[1])
    print('outcome:', r.status_code, urllib.parse.urlparse(url).path, 'logged in' if logged_in() else 'not logged in')
