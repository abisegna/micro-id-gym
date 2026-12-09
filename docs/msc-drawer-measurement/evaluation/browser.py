"""Copy of ../../msc-drawer-conformance-apps/app_flow.py (SHA-256 df81d888...) with additions: --protected (below), and the start options
(--start-method/--start-json/--start-form/--csrf/--url-field) that send what a Client's login button JavaScript sends:
after the login, the protected page of the Client is requested directly (not through MSC Logger) with the cookies of
the session, and its status and whether the marker is present are printed. Nothing else changes.

Drives one login like a browser on a Client that is an unmodified application or library. Prints status lines only.

Usage: app_flow.py --proxy URL --start URL --callback-path PATH [--tamper-state] [--drop-param NAME] [--header NAME=VALUE]
  --tamper-state     replaces the state in the callback before it reaches the Client
  --drop-param NAME  removes the parameter NAME (state or code) from the callback
"""
import argparse, html, json, os, re, urllib.parse
import requests

HERE = os.path.dirname(os.path.abspath(__file__))
ENV = dict(l.strip().split('=', 1) for l in open(os.path.join(HERE, '..', '..', 'msc-drawer-conformance-keycloak', '.env'))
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
ap.add_argument('--protected')   # URL of the protected page, checked after the login
ap.add_argument('--marker', default='')
ap.add_argument('--protected-method', default='GET')
ap.add_argument('--bearer-field')   # dotted path, in the JSON body of the callback response, of a bearer token for the protected page
# What the login button's JavaScript sends, for Clients whose start is not a plain GET (all optional):
ap.add_argument('--start-method', default='GET')
ap.add_argument('--start-json')     # JSON body of the start request
ap.add_argument('--start-form')     # JSON object of form fields of the start request; '{csrf}' is replaced
ap.add_argument('--csrf')           # JSON {"path":..., "field":...}: GET path first, take field of its JSON body as {csrf}
ap.add_argument('--start-link')     # regex: on the start page, follow the first <a href> that matches (the user's click on the login link)
ap.add_argument('--url-field')      # dotted path, in the JSON body of the start response, of the authorization URL
ap.add_argument('--forward-uri', action='store_true')       # adds X-Forwarded-Uri, as a reverse proxy in front of the Client does
args = ap.parse_args()
import atexit


def protected():
    if not args.protected:
        return
    p = requests.Session(); p.trust_env = False; p.cookies = s.cookies
    for c in p.cookies:
        c.secure = False
    try:
        h = dict(EXTRA, Origin='{0.scheme}://{0.netloc}'.format(urllib.parse.urlparse(args.protected)))
        if args.bearer_field:
            tok = dotted(cb_body[0], args.bearer_field)
            if tok:
                h['Authorization'] = 'Bearer ' + tok
        r = p.request(args.protected_method, args.protected, allow_redirects=False, timeout=30, headers=h)
        print('protected:', r.status_code, 'marker' if args.marker and args.marker in r.text else 'no-marker')
    except requests.RequestException as e:
        print('protected: 0 no-marker', type(e).__name__)


atexit.register(protected)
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
        if isinstance(data, tuple):          # (method, kwargs) of a start request built from the options above
            r = s.request(data[0], url, allow_redirects=False, timeout=30, headers=dict(h or {}, **data[1].pop('headers', {})), **data[1])
        else:
            r = s.request('POST' if data is not None else 'GET', url, data=data, allow_redirects=False, timeout=30, headers=h)
        for sc in r.raw.headers.getlist('Set-Cookie'):   # browsers accept Domain=localhost, the cookie jar of Python does not
            if re.search(r';\s*Domain=localhost\s*(;|$)', sc, re.I):
                name, _, value = sc.split(';', 1)[0].partition('=')
                s.cookies.set(name.strip(), value.strip(), domain='localhost.local', path='/')
        return r.status_code, r.headers.get('Location'), r.text
    except requests.RequestException as e:
        return 0, None, f'connection failed ({type(e).__name__})'


seen_state = [None]
cb_body = ['']


def dotted(text, path):
    try:
        v = json.loads(text)
        for k in path.split('.'):
            v = v[k]
        return v
    except Exception:
        return None


def follow(url, data=None, hops=10):
    for _ in range(hops):
        u = urllib.parse.urlparse(url)
        q = dict(urllib.parse.parse_qsl(u.query))
        if 'response_type' in q and 'state' in q:   # the authorization request to the IdP: remember this session's own state
            seen_state[0] = q['state']
        if u.path.endswith('/protocol/openid-connect/auth') and 'client_id' in q:   # names only, for the results table
            print('authorization-request-params:', ','.join(sorted(q)))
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
        if callback:
            cb_body[0] = body
            if loc:
                print('callback-location-params:', ','.join(sorted(dict(urllib.parse.parse_qsl(urllib.parse.urlparse(loc).query)) | dict(urllib.parse.parse_qsl(urllib.parse.urlparse(loc).fragment)))))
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
if args.protected and not args.bearer_field:   # the same page without a session, to show the marker means "logged in"
    try:
        a = requests.Session(); a.trust_env = False
        r0 = a.request(args.protected_method, args.protected, allow_redirects=False, timeout=30,
                       headers=dict(EXTRA, Origin='{0.scheme}://{0.netloc}'.format(urllib.parse.urlparse(args.protected))))
        print('protected-without-login:', r0.status_code, 'marker' if args.marker and args.marker in r0.text else 'no-marker')
    except requests.RequestException as e:
        print('protected-without-login: 0 no-marker', type(e).__name__)
print('start login')
if args.start_method != 'GET' or args.start_json or args.start_form or args.csrf:
    o = urllib.parse.urlparse(args.start); kw = {'headers': {'Origin': f'{o.scheme}://{o.netloc}'}}
    csrf = ''
    if args.csrf:
        c = json.loads(args.csrf)
        st_, _, b_ = fetch(f'{o.scheme}://{o.netloc}{c["path"]}')
        csrf = dotted(b_, c['field']) or ''
        print(f'  {st_} {c["path"]} (csrf {"found" if csrf else "NOT found"})')
    if args.start_json:
        kw['json'] = json.loads(args.start_json)
    if args.start_form:
        kw['data'] = {k: v.replace('{csrf}', csrf) for k, v in json.loads(args.start_form).items()}
    status, loc, body = fetch(args.start, (args.start_method, kw))
    print(f'  {status} {o.path} ({args.start_method})' + (f' -> {urllib.parse.urlparse(loc).path}' if loc else ''))
    nxt = urllib.parse.urljoin(args.start, loc) if loc else None
    if not nxt and args.url_field:
        nxt = dotted(body, args.url_field)
        print('  authorization URL taken from the JSON response' if nxt else '  no authorization URL in the response')
    status, url, body = follow(nxt) if nxt else (status, args.start, body)
elif args.url_field:
    status, loc, body = fetch(args.start)
    nxt = urllib.parse.urljoin(args.start, loc) if loc else dotted(body, args.url_field)
    print(f'  {status} {urllib.parse.urlparse(args.start).path}' + (' (authorization URL taken from the JSON response)' if not loc and nxt else ''))
    status, url, body = follow(nxt) if nxt else (status, args.start, body)
else:
    status, url, body = follow(args.start)
if args.start_link and status == 200 and 'kc-form-login' not in body:
    m = next((h for h in re.findall(r'<a\b[^>]*href="([^"]+)"', body) if re.search(args.start_link, html.unescape(h))), None)
    print('  link to the login ' + ('followed' if m else 'NOT found') + ' on the start page')
    if m:
        status, url, body = follow(urllib.parse.urljoin(url, html.unescape(m)))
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
fp = re.search(r'<form[^>]*method="post"[^>]*action="([^"]+)"[^>]*>(.*?)</form>', body or '', re.S | re.I)
if status == 200 and fp and urllib.parse.urlparse(html.unescape(fp.group(1))).path == args.callback_path:
    # response_mode=form_post: the IdP page auto-submits the callback as a POST (what its JavaScript does)
    q = {html.unescape(n): html.unescape(v) for n, v in re.findall(r'<input[^>]*name="([^"]+)"[^>]*value="([^"]*)"', fp.group(2), re.I)}
    if args.tamper_state:
        q['state'] = 'attacker-chosen-state'; print('  (state replaced in the callback)')
    if args.drop_param:
        q.pop(args.drop_param, None); print(f'  ({args.drop_param} removed from the callback)')
    cburl = html.unescape(fp.group(1))
    st_, loc_, body = fetch(cburl, q)
    print(f'callback: {st_} {args.callback_path} (form_post)' + (f' -> {urllib.parse.urlparse(loc_).path}' if loc_ else ''))
    cb_body[0] = body
    status, url = st_, cburl
    if loc_:
        status, url, body = follow(urllib.parse.urljoin(cburl, loc_))
print('outcome:', status, urllib.parse.urlparse(url).path, re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', re.sub(r'<(script|style)\b.*?</\1>', ' ', body, flags=re.S)))[:100].strip())
