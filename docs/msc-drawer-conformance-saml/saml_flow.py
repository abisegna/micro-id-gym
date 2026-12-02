"""Drive one SAML 2.0 Web Browser SSO login end to end, like a browser, and report the outcome.

Usage: python3 saml_flow.py [--proxy URL] [--tamper-inresponseto] [--tamper-relaystate] [--drop-param NAME]
  --proxy URL              send the browser traffic through this proxy, e.g. http://127.0.0.1:8081
  --tamper-inresponseto    replace InResponseTo in the Response (and in its SubjectConfirmationData) before the
                           browser posts it to the SP (an unsolicited or replayed Response, as in login CSRF)
  --tamper-relaystate      replace RelayState in the posted form
  --drop-param NAME        remove the field NAME (e.g. SAMLResponse, RelayState) from the posted form
Prints only status lines, never credentials or assertions.
"""
import argparse, base64, html, html.parser, http.cookiejar, os, re, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ENV = dict(l.strip().split('=', 1) for l in open(os.path.join(HERE, '..', 'msc-drawer-conformance-keycloak', '.env'))
           if '=' in l and not l.startswith('#'))
SP_BASE = os.environ.get('SP_BASE', 'http://localhost:5060')
ap = argparse.ArgumentParser()
ap.add_argument('--proxy')
ap.add_argument('--tamper-inresponseto', action='store_true')
ap.add_argument('--tamper-relaystate', action='store_true')
ap.add_argument('--drop-param')
args = ap.parse_args()


class Forms(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.login = None
        self.post = None          # (action, {name: value}) of a form that posts a SAML message
        self._cur = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == 'form':
            if a.get('id') == 'kc-form-login':
                self.login = a.get('action')
            self._cur = (a.get('action'), {})
        elif tag == 'input' and self._cur is not None and a.get('name'):
            self._cur[1][a['name']] = a.get('value') or ''

    def handle_endtag(self, tag):
        if tag == 'form' and self._cur is not None:
            if 'SAMLResponse' in self._cur[1] or 'SAMLRequest' in self._cur[1]:
                self.post = self._cur
            self._cur = None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect(),
                                     urllib.request.ProxyHandler({'http': args.proxy, 'https': args.proxy} if args.proxy else {}))


def fetch(url, data=None):
    for c in jar:
        c.secure = False
    try:
        r = opener.open(urllib.request.Request(url, data=data), timeout=20)
        return r.status, r.headers.get('Location'), r.read().decode(errors='replace')
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get('Location'), e.read().decode(errors='replace')
    except Exception as e:
        return 0, None, f'connection failed ({type(e).__name__})'


def follow(url, data=None, max_hops=6):
    for _ in range(max_hops):
        status, loc, body = fetch(url, data)
        data = None
        u = urllib.parse.urlparse(url)
        print(f'  {status} {u.netloc}{u.path}' + (f' -> {urllib.parse.urlparse(loc).netloc}{urllib.parse.urlparse(loc).path}' if loc else ''))
        if not loc:
            return status, url, body
        url = urllib.parse.urljoin(url, loc)
    return status, url, body


def post_saml(form):
    action, fields = form
    fields = dict(fields)
    if args.tamper_inresponseto and 'SAMLResponse' in fields:
        xml = base64.b64decode(fields['SAMLResponse']).decode()
        xml = re.sub(r'InResponseTo="[^"]*"', 'InResponseTo="id-attacker-chosen"', xml)
        fields['SAMLResponse'] = base64.b64encode(xml.encode()).decode()
        print('  (InResponseTo replaced in the Response)')
    if args.tamper_relaystate and 'RelayState' in fields:
        fields['RelayState'] = 'attacker-chosen-relaystate'
        print('  (RelayState replaced in the form)')
    if args.drop_param and args.drop_param in fields:
        del fields[args.drop_param]
        print(f'  ({args.drop_param} removed from the form)')
    print(f'post SAML form to {urllib.parse.urlparse(action).netloc}{urllib.parse.urlparse(action).path}')
    return follow(html.unescape(action), urllib.parse.urlencode(fields).encode())


print('start login')
status, url, page = follow(SP_BASE + '/login')
f = Forms(); f.feed(page)
if f.post:                                  # existing IdP session: the IdP answers with the Response directly
    status, url, body = post_saml(f.post)
elif not f.login:
    print('outcome: no login form (', status, re.sub(r'<[^>]+>', ' ', page)[:160].strip(), ')')
    raise SystemExit(0)
else:
    data = urllib.parse.urlencode({'username': ENV['TEST_USER'], 'password': ENV['TEST_USER_PASSWORD'], 'credentialId': ''}).encode()
    print('submit credentials')
    status, url, body = follow(html.unescape(f.login), data)
    g = Forms(); g.feed(body)
    if g.post:
        status, url, body = post_saml(g.post)
print('outcome:', status, re.sub(r'<[^>]+>', ' ', body)[:160].strip())
