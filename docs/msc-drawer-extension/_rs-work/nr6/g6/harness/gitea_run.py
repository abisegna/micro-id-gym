#!/usr/bin/env python3
"""nr6 g6 - one run against a Gitea release: OAuth2 authorization code login (scope read:user) through the MSC Logger
proxy (User-Agent and Client listeners), then the presentation of the access token to Gitea, then the Checker.
Gitea is authorization server and protected resource on one host: the Logger names an actor per host, so the actor
is "AS" for both and the model restricts the presentation to the resource paths.

usage: gitea_run.py <scratch dir> <jar> <model.json> <out dir> <gitea port> <case> <cell> <ua port> <client port>
  case = basic-scope  (GHSA-9r5x-wg6m-x2rc)   attack: PATCH /api/v1/user/settings, token as HTTP Basic user name
         repo-home    (GHSA-cp3q-vrj2-ghhh)   attack: GET /<user>/secretrepo (private), token as HTTP Basic password
  cell = conforming | attack
Conforming (both cases): GET /api/v1/user (covered by read:user), once as Bearer and once as HTTP Basic.
Writes <out dir>/{config.json, events.jsonl, checker-report.json, driver-summary.json}. The password of the test
user (<scratch>/user.pw), the client secret and the token never reach a file of the repository; the run aborts if
one of them is found in events.jsonl."""
import base64, hashlib, http.cookiejar, json, os, re, secrets, socket, subprocess, sys, time
import urllib.error, urllib.parse, urllib.request

USER = "nr6user"
REDIRECT = "http://localhost:13699/cb"   # never contacted


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def opener_via(port, jar=None):
    hs = [urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{port}"}), NoRedirect()]
    if jar is not None:
        hs.append(urllib.request.HTTPCookieProcessor(jar))
    return urllib.request.build_opener(*hs)


def call(op, url, data=None, headers=None, method=None):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method or ("POST" if data is not None else "GET"))
    try:
        r = op.open(req, timeout=30)
        return r.status, r.headers, r.read().decode("utf8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode("utf8", "replace")


def config(port, ua, cl):
    base = f"localhost:{port}"
    form = ["application/x-www-form-urlencoded"]
    return {"protocol": "OIDC", "sessionId": "nr6g6-gitea", "webapp": "", "eventLog": "events.jsonl", "keepAnomalous": True,
            "defaultSource": "User-Agent", "listeners": {str(ua): "User-Agent", str(cl): "Client"},
            "endpoints": [{"actor": "AS", "host": base, "path": "/user/login"},
                          {"actor": "AS", "host": base, "path": "/login/oauth/authorize", "methods": ["GET"]},
                          {"actor": "AS", "host": base, "path": "/login/oauth/grant", "methods": ["POST"], "contentTypes": form},
                          {"actor": "AS", "host": base, "path": "/login/oauth/access_token", "methods": ["POST"], "contentTypes": form},
                          {"actor": "AS", "host": base, "path": "/api/v1/*"},
                          {"actor": "AS", "host": base, "path": f"/{USER}/secretrepo"}],
            "labels": [{"label": "LoginInit", "generic": "Request", "path": "/user/login"},
                       {"label": "AuthRequest", "generic": "Request", "path": "/login/oauth/authorize",
                        "mandatoryParams": ["response_type", "client_id", "redirect_uri"]},
                       {"label": "AuthResponse", "generic": "Response", "path": "/login/oauth/grant", "requiredParams": ["code"]},
                       {"label": "AuthResponse", "generic": "Response", "path": "/login/oauth/authorize", "requiredParams": ["code"]},
                       {"label": "TokenRequest", "generic": "Request", "path": "/login/oauth/access_token", "mandatoryParams": ["grant_type"]},
                       {"label": "TokenResponse", "generic": "Response", "path": "/login/oauth/access_token", "mandatoryParams": ["access_token"]},
                       {"label": "ResourceRequest", "generic": "Request", "path": "/api/v1/*"},
                       {"label": "ResourceRequest", "generic": "Request", "path": f"/{USER}/secretrepo"}],
            # "Authorization" is NOT listed: with it and client_id the Logger would record the Basic user name (here: the token)
            "metadata": ["response_type", "client_id", "redirect_uri", "scope", "state", "code", "code_challenge",
                         "code_challenge_method", "code_verifier", "grant_type", "client_secret", "access_token",
                         "refresh_token", "token_type", "expires_in", "error", "error_description", "WWW-Authenticate"],
            # bearer = RFC 6750; header Authorization = the only way the shipped Logger can record a request whose
            # token travels in HTTP Basic (the whole header value is taken as the token, hence an opaque one)
            "presentedTokens": {"bearer": True, "cookies": [], "headers": ["Authorization"], "params": [], "actors": ["AS"], "jwks": []}}


def port_open(p):
    s = socket.socket(); s.settimeout(0.3)
    try:
        s.connect(("127.0.0.1", p)); return True
    except OSError:
        return False
    finally:
        s.close()


def basic(u, p):
    return "Basic " + base64.b64encode(f"{u}:{p}".encode()).decode()


def main():
    scratch, jar, model, out, port, case, cell, ua_p, cl_p = sys.argv[1:10]
    port, ua_p, cl_p = int(port), int(ua_p), int(cl_p)
    os.makedirs(out)
    json.dump(config(port, ua_p, cl_p), open(os.path.join(out, "config.json"), "w"), indent=1)
    pw = open(os.path.join(scratch, "user.pw")).read().strip()
    base = f"http://localhost:{port}"
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    # out of band: a new confidential OAuth2 application for the run
    st, _, body = call(direct, base + "/api/v1/user/applications/oauth2",
                       data=json.dumps({"name": "nr6g6-" + os.urandom(4).hex(), "redirect_uris": [REDIRECT], "confidential_client": True}).encode(),
                       headers={"Content-Type": "application/json", "Authorization": basic(USER, pw)})
    app = json.loads(body)
    log = open(os.path.join(scratch, "proxy-" + os.path.basename(out) + "-" + os.urandom(3).hex() + ".log"), "w")
    proxy = subprocess.Popen(["java", "-Xmx96m", "-cp", jar, "eu.fbk.msclogger.StandaloneProxy", "config.json"], cwd=out, stdout=log, stderr=subprocess.STDOUT)
    summary = {"case": case, "cell": cell, "steps": []}
    token = None
    try:
        for _ in range(150):
            if port_open(ua_p) and port_open(cl_p):
                break
            time.sleep(0.1)
        else:
            raise SystemExit("proxy did not start")
        ua = opener_via(ua_p, http.cookiejar.CookieJar())
        cl = opener_via(cl_p)
        st, _, body = call(ua, base + "/user/login")
        m = re.search(r'name="_csrf" value="([^"]+)"', body)
        fields = {"user_name": USER, "password": pw}
        if m:
            fields["_csrf"] = m.group(1)
        st, h, _ = call(ua, base + "/user/login", data=urllib.parse.urlencode(fields).encode(),
                        headers={"Content-Type": "application/x-www-form-urlencoded"})
        summary["steps"].append(["login", st])
        verifier = secrets.token_urlsafe(32)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        q = urllib.parse.urlencode({"client_id": app["client_id"], "redirect_uri": REDIRECT, "response_type": "code", "scope": "read:user",
                                    "state": secrets.token_hex(8), "code_challenge": challenge, "code_challenge_method": "S256"})
        st, h, body = call(ua, base + "/login/oauth/authorize?" + q)
        summary["steps"].append(["authorize", st])
        if st == 200:
            f = {}
            for inp in re.findall(r"<input([^>]*)>", body):
                n = re.search(r'name="([^"]+)"', inp); v = re.search(r'value="([^"]*)"', inp)
                if n:
                    f[n.group(1)] = v.group(1) if v else ""
            f["granted"] = "true"
            summary["consent_scope_field"] = f.get("scope")
            st, h, _ = call(ua, base + "/login/oauth/grant", data=urllib.parse.urlencode(f).encode(),
                            headers={"Content-Type": "application/x-www-form-urlencoded"})
            summary["steps"].append(["grant", st])
        cm = re.search(r"[?&]code=([^&]+)", h.get("Location", "") or "")
        if not cm:
            raise SystemExit(f"no code in redirect (status {st})")
        data = urllib.parse.urlencode({"grant_type": "authorization_code", "code": urllib.parse.unquote(cm.group(1)), "redirect_uri": REDIRECT,
                                       "client_id": app["client_id"], "client_secret": app["client_secret"], "code_verifier": verifier}).encode()
        st, _, body = call(cl, base + "/login/oauth/access_token", data=data, headers={"Content-Type": "application/x-www-form-urlencoded"})
        tr = json.loads(body) if st == 200 else {}
        token = tr.get("access_token")
        summary["steps"].append(["token", st, sorted(tr.keys())])
        if not token:
            raise SystemExit("no access token")
        parts = token.split(".")
        if len(parts) == 3:   # claim NAMES of the access token only (no values)
            pad = lambda s: s + "=" * (-len(s) % 4)
            summary["access_token_header"] = json.loads(base64.urlsafe_b64decode(pad(parts[0])))
            summary["access_token_claim_names"] = sorted(json.loads(base64.urlsafe_b64decode(pad(parts[1]))).keys())
        else:
            summary["access_token_format"] = "opaque"
        if cell == "conforming":
            st, _, _ = call(cl, base + "/api/v1/user", headers={"Authorization": "Bearer " + token})
            summary["steps"].append(["GET /api/v1/user (Bearer)", st])
            st, _, _ = call(cl, base + "/api/v1/user", headers={"Authorization": basic(token, "x-oauth-basic")})
            summary["steps"].append(["GET /api/v1/user (Basic token:x-oauth-basic)", st])
        elif case == "basic-scope":
            st, _, body = call(cl, base + "/api/v1/user/settings", data=json.dumps({"description": "nr6g6 " + os.urandom(3).hex()}).encode(),
                               headers={"Content-Type": "application/json", "Authorization": basic(token, "x-oauth-basic")}, method="PATCH")
            summary["steps"].append(["PATCH /api/v1/user/settings (Basic token:x-oauth-basic)", st])
        elif case == "repo-home":
            st, _, body = call(cl, base + f"/{USER}/secretrepo", headers={"Authorization": basic(USER, token)})
            summary["steps"].append([f"GET /{USER}/secretrepo (Basic user:token)", st, "canary_in_body=" + str("NR6G6-CANARY-PRIVATE" in body)])
        time.sleep(1.0)
    finally:
        proxy.terminate(); proxy.wait(timeout=20); log.close()
        json.dump(summary, open(os.path.join(out, "driver-summary.json"), "w"), indent=1)
    ev = open(os.path.join(out, "events.jsonl")).read()
    for name, s in (("token", token), ("client secret", app["client_secret"]), ("password", pw),
                    ("basic token", base64.b64encode(f"{token}:x-oauth-basic".encode()).decode()),
                    ("basic user:token", base64.b64encode(f"{USER}:{token}".encode()).decode())):
        if s and s in ev:
            os.rename(os.path.join(out, "events.jsonl"), os.path.join(scratch, "LEAK-" + os.path.basename(out) + "-" + os.urandom(3).hex() + ".jsonl"))
            raise SystemExit(f"{name} found in events.jsonl: file moved to the scratch directory")
    subprocess.run(["java", "-cp", jar, "eu.fbk.msclogger.conformance.Checker", os.path.abspath(model), "events.jsonl", "--json", "checker-report.json"],
                   cwd=out, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    rep = json.load(open(os.path.join(out, "checker-report.json")))[0]
    print(out.split("/runs/")[-1], summary["steps"][-1], sorted({v["code"] for v in rep.get("violations", [])}), flush=True)


if __name__ == "__main__":
    main()
