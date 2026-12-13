#!/usr/bin/env python3
"""One run of the hydra case (GHSA-3p3g-vpw6-4w66 / CVE-2020-5300, requirement I19).
Deployment: official oryd/hydra image, DSN=memory, one private_key_jwt client created through the admin API.
The driver plays the browser, the client and the login/consent application (it accepts the login and consent
challenges through hydra's admin API, so no interactive page is needed).
Recorded messages: the authorization request that hydra answers with the code (the last hop of hydra's own
login/consent redirect chain; the earlier hops go to the login/consent application and are not messages of
RFC 6749, so they are sent directly) -> User-Agent listener; the token requests -> Client listener.

conforming: one authorization-code flow, client_assertion with a fresh jti.
attack (**, reconstruction: the advisory shows the replay on client_credentials, the shipped model is the
authorization-code flow): two codes in one session (same state), the SAME client_assertion jti on both token
requests.
usage: run_hydra.py <jar> <model.json> <label> <public_port> <admin_port> <mode> <n> <privpem>"""
import base64, http.cookiejar, json, os, re, secrets, socket, subprocess, sys, time
import urllib.error, urllib.request, urllib.parse
HERE = os.path.dirname(os.path.abspath(__file__))
UA, CL = 12910, 12911
CID = "msc-pkjwt-client"
REDIRECT = "http://localhost:12919/cb"


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def sign_assertion(priv, aud, jti):
    now = int(time.time())
    hdr = {"alg": "RS256", "typ": "JWT", "kid": "msc-key-1"}
    pl = {"iss": CID, "sub": CID, "aud": aud, "jti": jti, "iat": now, "exp": now + 300}
    s = b64u(json.dumps(hdr, separators=(",", ":")).encode()) + "." + b64u(json.dumps(pl, separators=(",", ":")).encode())
    sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", priv], input=s.encode(), capture_output=True).stdout
    return s + "." + b64u(sig)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def call(op, url, data=None, headers=None, method=None):
    r = urllib.request.Request(url, data=data, headers=headers or {}, method=method or ("POST" if data is not None else "GET"))
    try:
        x = op.open(r, timeout=30)
        return x.status, x.headers, x.read().decode("utf8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode("utf8", "replace")


def config(pub):
    base = f"localhost:{pub}"
    form = ["application/x-www-form-urlencoded"]
    return {"protocol": "OIDC", "sessionId": "lnot-hydra", "webapp": "", "eventLog": "events.jsonl",
            "keepAnomalous": True, "defaultSource": "User-Agent", "listeners": {str(UA): "User-Agent", str(CL): "Client"},
            "endpoints": [{"actor": "AS", "host": base, "path": "/oauth2/auth", "methods": ["GET"]},
                          {"actor": "AS", "host": base, "path": "/oauth2/token", "methods": ["POST"], "contentTypes": form}],
            "labels": [{"label": "AuthRequest", "generic": "Request", "path": "/oauth2/auth",
                        "mandatoryParams": ["response_type", "client_id", "redirect_uri"]},
                       {"label": "AuthResponse", "generic": "Response", "path": "/oauth2/auth", "requiredParams": ["Location"]},
                       {"label": "TokenRequest", "generic": "Request", "path": "/oauth2/token", "mandatoryParams": ["grant_type"]},
                       {"label": "TokenResponse", "generic": "Response", "path": "/oauth2/token", "mandatoryParams": ["access_token"]}],
            "redact": ["code", "access_token", "id_token", "refresh_token", "client_secret", "client_assertion", "code_verifier", "token",
                       "consent_verifier", "login_verifier"],
            "metadata": ["response_type", "client_id", "redirect_uri", "scope", "state", "code", "grant_type",
                         "client_secret", "client_assertion", "client_assertion_type", "authenticated_client", "Authorization",
                         "access_token", "refresh_token", "token_type", "error", "error_description", "Location"]}


def port_open(port):
    s = socket.socket(); s.settimeout(0.3)
    try:
        s.connect(("127.0.0.1", port)); return True
    except OSError:
        return False
    finally:
        s.close()


def one_flow(pub, adm, priv, state, jti, steps, tag):
    base = f"http://localhost:{pub}"
    admin = f"http://localhost:{adm}"
    aud = base + "/oauth2/token"
    jar = http.cookiejar.CookieJar()
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPCookieProcessor(jar))
    ua = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{UA}"}), NoRedirect(), urllib.request.HTTPCookieProcessor(jar))
    cl = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{CL}"}), NoRedirect())
    plain = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    q = urllib.parse.urlencode({"response_type": "code", "client_id": CID, "redirect_uri": REDIRECT, "scope": "openid", "state": state})
    st, h, _ = call(direct, base + "/oauth2/auth?" + q)
    loc = h.get("Location", "")
    m = re.search(r"login_challenge=([^&]+)", loc)
    if not m:
        steps.append([tag + "-login-challenge", st, "none", loc[:80]]); return
    st, _, b = call(plain, admin + "/oauth2/auth/requests/login/accept?login_challenge=" + m.group(1),
                    json.dumps({"subject": "alice"}).encode(), {"Content-Type": "application/json"}, "PUT")
    st, h, _ = call(direct, json.loads(b)["redirect_to"])
    loc = h.get("Location", "")
    m = re.search(r"consent_challenge=([^&]+)", loc)
    if not m:
        steps.append([tag + "-consent-challenge", st, "none", loc[:80]]); return
    st, _, b = call(plain, admin + "/oauth2/auth/requests/consent/accept?consent_challenge=" + m.group(1),
                    json.dumps({"grant_scope": ["openid"]}).encode(), {"Content-Type": "application/json"}, "PUT")
    # last hop: the authorization request that the AS answers with the code -> recorded
    st, h, _ = call(ua, json.loads(b)["redirect_to"])
    loc = h.get("Location", "")
    m = re.search(r"[?&]code=([^&]+)", loc)
    steps.append([tag + "-authorize", st, "code" if m else "no_code"])
    if not m:
        return
    code = urllib.parse.unquote(m.group(1))
    ca = sign_assertion(priv, aud, jti)
    fields = {"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT, "client_id": CID,
              "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion": ca}
    st, _, b = call(cl, base + "/oauth2/token", urllib.parse.urlencode(fields).encode(), {"Content-Type": "application/x-www-form-urlencoded"})
    try:
        err = json.loads(b).get("error", "")
    except ValueError:
        err = ""
    steps.append([tag + "-token", st, "token_issued" if '"access_token"' in b else "no_token", err])


def drive(pub, adm, priv, mode):
    steps = []
    if mode == "conforming":
        one_flow(pub, adm, priv, secrets.token_hex(8), "jti-" + secrets.token_hex(8), steps, "c")
    else:
        state = secrets.token_hex(8)
        jti = "jti-reuse-" + secrets.token_hex(6)
        one_flow(pub, adm, priv, state, jti, steps, "a1")
        one_flow(pub, adm, priv, state, jti, steps, "a2")
    return {"mode": mode, "steps": steps}


def main():
    jar, model, label, pub, adm, mode, n, priv = sys.argv[1:9]
    jar = os.path.abspath(jar); model = os.path.abspath(model); priv = os.path.abspath(priv)
    run = os.path.join(HERE, "runs", f"{label}-{mode}-{n}")
    os.makedirs(run, exist_ok=True)
    json.dump(config(int(pub)), open(os.path.join(run, "config.json"), "w"), indent=1)
    log = open(os.path.join(run, "proxy.log"), "w")
    proxy = subprocess.Popen(["java", "-cp", jar, "eu.fbk.msclogger.StandaloneProxy", "config.json"], cwd=run, stdout=log, stderr=subprocess.STDOUT)
    try:
        for _ in range(150):
            if port_open(UA) and port_open(CL):
                break
            time.sleep(0.1)
        else:
            raise SystemExit("proxy did not start")
        summary = drive(int(pub), int(adm), priv, mode)
        json.dump(summary, open(os.path.join(run, "driver-summary.json"), "w"))
        time.sleep(1.0)
    finally:
        proxy.terminate(); proxy.wait(timeout=20); log.close()
        for _ in range(50):
            if not port_open(UA):
                break
            time.sleep(0.1)
    subprocess.run(["java", "-cp", jar, "eu.fbk.msclogger.conformance.Checker", model, "events.jsonl", "--json", "checker-report.json"],
                   cwd=run, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    rep = json.load(open(os.path.join(run, "checker-report.json")))[0]
    print(os.path.basename(run), summary["steps"], sorted({v["code"] for v in rep.get("violations", [])}),
          {c["id"]: c["status"] for c in rep["constraints"] if c["id"] in ("I19",)}, flush=True)


if __name__ == "__main__":
    main()
