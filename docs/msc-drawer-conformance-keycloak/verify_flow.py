"""Drive one Authorization Code Flow end to end, like a browser, and report the outcome.

Usage: python3 verify_flow.py [--proxy URL] [--tamper-state] [--drop-param NAME]
  --proxy URL      send the browser (front-channel) traffic through this proxy, e.g. http://127.0.0.1:8081
  --tamper-state   replace the state in the authorization response before it reaches the Client
                   (simulates an attacker-controlled callback, as in a login CSRF attack)
  --drop-param NAME  remove the parameter NAME (e.g. code, state) from the callback before it reaches the Client
Prints only status lines, never credentials or tokens.
"""
import argparse, html.parser, http.cookiejar, os, re, ssl, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ENV = dict(l.strip().split('=', 1) for l in open(os.path.join(HERE, '.env')) if '=' in l and not l.startswith('#'))
ap = argparse.ArgumentParser()
ap.add_argument('--proxy')
ap.add_argument('--tamper-state', action='store_true')
ap.add_argument('--drop-param')
args = ap.parse_args()


class FormParser(html.parser.HTMLParser):
    action = None
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == 'form' and a.get('id') == 'kc-form-login':
            self.action = a.get('action')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


jar = http.cookiejar.CookieJar()
RP_BASE = os.environ.get('RP_BASE', 'http://localhost:5050')   # https://localhost:5050 for the TLS runs
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect(),
                                     urllib.request.ProxyHandler({'http': args.proxy, 'https': args.proxy} if args.proxy else {}),
                                     urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=os.environ.get('CA_FILE'))))


def fetch(url, data=None):
    """One request without following redirects; returns (status, location, body)."""
    for c in jar:            # Keycloak marks cookies Secure; browsers send them to http://localhost, cookiejar does not
        c.secure = False
    try:
        r = opener.open(urllib.request.Request(url, data=data), timeout=20)
        return r.status, r.headers.get('Location'), r.read().decode(errors='replace')
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get('Location'), e.read().decode(errors='replace')
    except (urllib.error.URLError, OSError, Exception) as e:   # e.g. redirected to a host nobody listens on
        return 0, None, f'connection failed ({type(e).__name__})'


def follow(url, data=None, max_hops=6):
    for _ in range(max_hops):
        status, loc, body = fetch(url, data)
        data = None
        path = urllib.parse.urlparse(url).path
        print(f'  {status} {path}' + (f' -> {urllib.parse.urlparse(loc).netloc}{urllib.parse.urlparse(loc).path}' if loc else ''))
        if not loc:
            return status, url, body
        if args.tamper_state and urllib.parse.urlparse(loc).path == '/cb' and 'state=' in loc:
            loc = re.sub(r'state=[^&]*', 'state=attacker-chosen-state', loc)
            print('  (state replaced in the callback)')
        if args.drop_param and urllib.parse.urlparse(loc).path == '/cb':
            loc = re.sub(r'([?&])' + re.escape(args.drop_param) + r'=[^&]*&?', r'\1', loc).rstrip('&?')
            print(f'  ({args.drop_param} removed from the callback)')
        url = urllib.parse.urljoin(url, loc)
    return status, url, body


print('start login')
status, url, page = follow(RP_BASE + '/login')
p = FormParser(); p.feed(page)
if not p.action:
    print('outcome: no login form (', status, re.sub(r'<[^>]+>', ' ', page)[:160].strip(), ')')
    raise SystemExit(0)
data = urllib.parse.urlencode({'username': ENV['TEST_USER'], 'password': ENV['TEST_USER_PASSWORD'], 'credentialId': ''}).encode()
print('submit credentials')
status, url, body = follow(p.action.replace('&amp;', '&'), data)
print('outcome:', status, re.sub(r'<[^>]+>', ' ', body)[:160].strip())
