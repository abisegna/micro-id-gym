"""Minimal stdlib HTTP client: explicit proxy, cookie jar, no automatic redirects (every hop goes through the proxy)."""
import http.cookiejar, urllib.request, urllib.error, urllib.parse

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

class Client:
    def __init__(self, proxy_port):
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({'http': f'http://127.0.0.1:{proxy_port}'}),
            urllib.request.HTTPCookieProcessor(self.jar), NoRedirect())

    def request(self, method, url, headers=None, data=None):
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
        if body is not None:
            req.add_header('Content-Type', 'application/x-www-form-urlencoded')
        try:
            r = self.opener.open(req, timeout=30)
            return r.status, dict(r.headers), r.read().decode('utf-8', 'replace')
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read().decode('utf-8', 'replace')
