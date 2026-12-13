"""Stdlib SP-initiated SAML browser driver for the social-auth-core InResponseTo case.
Routes every request through the MSC Logger proxy. conforming: IdP echoes the AuthnRequest ID in
InResponseTo. attack: the driver appends &m=attack so the IdP emits a mismatched InResponseTo.
T4 /app is followed regardless; S8 records whether the SP served the account after the bad InResponseTo.
Usage: saml_browser.py --proxy URL --sp URL --idphost HOST --login /login --app /app --mode conforming|attack"""
import sys, re, html, urllib.request, urllib.parse, http.cookiejar

a = sys.argv[1:]
def opt(n, d=None): return a[a.index(n) + 1] if n in a else d
PROXY = opt("--proxy"); SP = opt("--sp"); IDPHOST = opt("--idphost")
LOGIN = opt("--login", "/login"); APP = opt("--app", "/app"); MODE = opt("--mode", "conforming")

cj = http.cookiejar.CookieJar()
handlers = [urllib.request.HTTPCookieProcessor(cj)]
if PROXY:
    handlers.append(urllib.request.ProxyHandler({"http": PROXY}))
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *x): return None
handlers.append(NoRedirect())
op = urllib.request.build_opener(*handlers)

def req(url, data=None):
    r = urllib.request.Request(url, data=data.encode() if isinstance(data, str) else data,
                               method="POST" if data is not None else "GET")
    try:
        resp = op.open(r, timeout=30); return resp.getcode(), resp.read().decode("utf-8", "replace"), resp.headers.get("Location")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), e.headers.get("Location")

def follow(url, data=None, hops=15):
    code = body = loc = None
    for _ in range(hops):
        # inject attack mode when the browser is redirected to the IdP SSO endpoint
        if MODE == "attack" and data is None and IDPHOST in url and "/sso" in url and "m=attack" not in url:
            url = url + ("&" if "?" in url else "?") + "m=attack"
        code, body, loc = req(url, data); data = None
        print("  %s %s" % (code, urllib.parse.urlparse(url).path))
        if not loc: break
        url = urllib.parse.urljoin(url, loc)
    return code, body, url

# 1. SP-initiated login -> IdP /sso -> auto-post form to ACS
code, body, url = follow(SP + LOGIN)
m = re.search(r'action="([^"]+)"', body)
if not m:
    print("outcome:", code, "no-idp-form", re.sub(r"\s+", " ", body)[:160]); sys.exit(0)
f = {k: html.unescape(v) for k, v in re.findall(r'name="([^"]+)"\s+value="([^"]*)"', body)}
action = html.unescape(m.group(1))
# 2. POST SAMLResponse to ACS; on success the SP redirects to /app (T4 recorded naturally).
#    On rejection there is no redirect to /app, so no AppAccess transition is produced.
code, body, url = follow(action, urllib.parse.urlencode(f))
print("outcome:", code, urllib.parse.urlparse(url).path, re.sub(r"\s+", " ", body)[:160])
