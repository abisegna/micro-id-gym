#!/usr/bin/env python3
"""Drives a Gitea OAuth2 authorization code login (User-Agent and Client) through the MSC Logger proxy.
Adapted from the driver of _rs-work/idp-bind2. Nothing secret is written: the summary on stdout has no code or token.

Modes:
  conforming          login, one token request
  attack-expiry       login, wait --wait seconds, then the first token request with the code
  attack-reuse-late   login, token request, wait --wait seconds, then a second token request with the same code
  attack-reuse        login, token request, at once a second token request with the same code
"""
import argparse, base64, hashlib, http.cookiejar, json, re, secrets, time, urllib.error, urllib.parse, urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def opener_via(proxy_port, jar):
    proxy = urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{proxy_port}"})
    return urllib.request.build_opener(proxy, urllib.request.HTTPCookieProcessor(jar), NoRedirect())


def call(op, url, data=None, headers=None):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method="POST" if data is not None else "GET")
    try:
        r = op.open(req, timeout=30)
        return r.status, r.headers, r.read().decode("utf8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode("utf8", "replace")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--as-port", type=int, required=True)
    ap.add_argument("--client-id", required=True)
    ap.add_argument("--client-secret-file", required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--password-file", required=True)
    ap.add_argument("--ua-proxy", type=int, required=True)
    ap.add_argument("--client-proxy", type=int, required=True)
    ap.add_argument("--redirect-uri", required=True)
    ap.add_argument("--mode", required=True, choices=["conforming", "attack-expiry", "attack-reuse-late", "attack-reuse"])
    ap.add_argument("--wait", type=int, default=0)
    a = ap.parse_args()
    password = open(a.password_file).read().strip()
    secret = open(a.client_secret_file).read().strip()
    base = f"http://localhost:{a.as_port}"
    ua = opener_via(a.ua_proxy, http.cookiejar.CookieJar())
    cl = opener_via(a.client_proxy, http.cookiejar.CookieJar())
    summary = {"mode": a.mode, "steps": []}
    st, _, body = call(ua, base + "/user/login")
    m = re.search(r'name="_csrf" value="([^"]+)"', body)
    if not m:
        raise SystemExit("no login form")
    form = urllib.parse.urlencode({"_csrf": m.group(1), "user_name": a.user, "password": password}).encode()
    st, h, _ = call(ua, base + "/user/login", data=form, headers={"Content-Type": "application/x-www-form-urlencoded"})
    summary["steps"].append(("login", st))
    verifier = secrets.token_urlsafe(32)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    q = urllib.parse.urlencode({"client_id": a.client_id, "redirect_uri": a.redirect_uri, "response_type": "code",
                                "state": secrets.token_hex(8), "code_challenge": challenge, "code_challenge_method": "S256"})
    st, h, body = call(ua, base + "/login/oauth/authorize?" + q)
    summary["steps"].append(("authorize", st))
    if st == 200:   # consent of the first authorization of this client
        fields = {}
        for inp in re.findall(r"<input([^>]*)>", body):
            n = re.search(r'name="([^"]+)"', inp)
            v = re.search(r'value="([^"]*)"', inp)
            if n:
                fields[n.group(1)] = v.group(1) if v else ""
        fields["granted"] = "true"
        st, h, _ = call(ua, base + "/login/oauth/grant", data=urllib.parse.urlencode(fields).encode(),
                        headers={"Content-Type": "application/x-www-form-urlencoded"})
        summary["steps"].append(("grant", st))
    elif st not in (302, 303):
        raise SystemExit(f"authorize returned {st}")
    cm = re.search(r"[?&]code=([^&]+)", h.get("Location", ""))
    if not cm:
        raise SystemExit(f"no code in redirect (status {st})")
    code = urllib.parse.unquote(cm.group(1))

    def token(step):
        data = urllib.parse.urlencode({"grant_type": "authorization_code", "code": code, "redirect_uri": a.redirect_uri,
                                       "client_id": a.client_id, "client_secret": secret, "code_verifier": verifier}).encode()
        st, _, body = call(cl, base + "/login/oauth/access_token", data=data, headers={"Content-Type": "application/x-www-form-urlencoded"})
        summary["steps"].append((step, st, "token_issued" if '"access_token"' in body else "no_token"))

    if a.mode == "attack-expiry":
        summary["steps"].append(("waiting_s", a.wait))
        time.sleep(a.wait)
    token("token")
    if a.mode == "attack-reuse-late":
        summary["steps"].append(("waiting_s", a.wait))
        time.sleep(a.wait)
    if a.mode in ("attack-reuse-late", "attack-reuse"):
        token("token-reuse")
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
