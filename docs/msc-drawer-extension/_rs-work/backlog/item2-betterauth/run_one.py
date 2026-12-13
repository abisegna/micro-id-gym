#!/usr/bin/env python3
"""One run of the better-auth case: Logger proxy + login + refresh + Checker.
usage: run_one.py <env.json in the scratch dir> <logger jar> <model.json> <label> <as_port> <mode> <n>
Modes: conforming (login, then a refresh request with the client secret) and attack (login, then the advisory's
request: grant_type=refresh_token with the refresh token and the client_id, without client_secret).
The User-Agent goes through listener 11360, the Client (and the attacker's request to the token endpoint) through
11361. A new user is registered for every run; passwords and secrets come from env.json and are not written here."""
import base64, hashlib, http.cookiejar, json, os, re, secrets, socket, subprocess, sys, time, urllib.error, urllib.parse, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__))
REDIRECT = "http://localhost:11319/cb"
UA, CL = 11360, 11361


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def opener(port, jar=None):
    hs = [urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{port}"}), NoRedirect()]
    if jar is not None:
        hs.append(urllib.request.HTTPCookieProcessor(jar))
    return urllib.request.build_opener(*hs)


def call(op, url, data=None, headers=None):
    r = urllib.request.Request(url, data=data, headers=headers or {}, method="POST" if data is not None else "GET")
    try:
        x = op.open(r, timeout=30)
        return x.status, x.headers, x.read().decode("utf8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode("utf8", "replace")


def config(as_port):
    base = f"localhost:{as_port}"
    form = ["application/x-www-form-urlencoded"]
    return {"protocol": "OIDC", "sessionId": "backlog-better-auth", "webapp": "", "eventLog": "events.jsonl", "keepAnomalous": True,
            "defaultSource": "User-Agent", "listeners": {str(UA): "User-Agent", str(CL): "Client"},
            "endpoints": [{"actor": "AS", "host": base, "path": "/api/auth/sign-up/email", "methods": ["POST"]},
                          {"actor": "AS", "host": base, "path": "/api/auth/oauth2/authorize", "methods": ["GET"]},
                          {"actor": "AS", "host": base, "path": "/api/auth/oauth2/token", "methods": ["POST"], "contentTypes": form}],
            "labels": [{"label": "LoginInit", "generic": "Request", "path": "/api/auth/sign-up/email"},
                       {"label": "AuthRequest", "generic": "Request", "path": "/api/auth/oauth2/authorize",
                        "mandatoryParams": ["response_type", "client_id", "redirect_uri"]},
                       {"label": "AuthResponse", "generic": "Response", "path": "/api/auth/oauth2/authorize", "requiredParams": ["code"]},
                       {"label": "TokenRequest", "generic": "Request", "path": "/api/auth/oauth2/token", "mandatoryParams": ["grant_type"]},
                       {"label": "TokenResponse", "generic": "Response", "path": "/api/auth/oauth2/token", "mandatoryParams": ["access_token"]}],
            "redact": ["code", "access_token", "id_token", "refresh_token", "client_secret", "client_assertion", "password", "code_verifier", "token"],
            "metadata": ["response_type", "client_id", "redirect_uri", "scope", "state", "code", "code_challenge",
                         "code_challenge_method", "code_verifier", "grant_type", "client_secret", "client_assertion", "Authorization",
                         "access_token", "refresh_token", "token_type", "error", "error_description", "Location"]}


def port_open(port):
    s = socket.socket(); s.settimeout(0.3)
    try:
        s.connect(("127.0.0.1", port)); return True
    except OSError:
        return False
    finally:
        s.close()


def drive(env, as_port, mode):
    base = f"http://localhost:{as_port}"
    ua, cl = opener(UA, http.cookiejar.CookieJar()), opener(CL)
    steps = []
    email = "u" + secrets.token_hex(5) + "@example.invalid"
    st, _, _ = call(ua, base + "/api/auth/sign-up/email", json.dumps({"email": email, "password": env["USER_PW"], "name": "U"}).encode(),
                    {"Content-Type": "application/json", "Origin": base})
    steps.append(["sign-up", st])
    verifier = secrets.token_urlsafe(32)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    q = urllib.parse.urlencode({"client_id": env["CLIENT_ID"], "redirect_uri": REDIRECT, "response_type": "code", "scope": "openid offline_access",
                                "state": secrets.token_hex(8), "code_challenge": challenge, "code_challenge_method": "S256"})
    st, h, _ = call(ua, base + "/api/auth/oauth2/authorize?" + q)
    steps.append(["authorize", st])
    code = urllib.parse.unquote(re.search(r"[?&]code=([^&]+)", h.get("Location", "")).group(1))

    def token(step, fields):
        st, _, body = call(cl, base + "/api/auth/oauth2/token", urllib.parse.urlencode(fields).encode(), {"Content-Type": "application/x-www-form-urlencoded"})
        try:
            j = json.loads(body)
        except ValueError:
            j = {}
        steps.append([step, st, "token_issued" if "access_token" in j else "no_token", j.get("error", "")])
        return j

    j = token("token", {"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT, "client_id": env["CLIENT_ID"],
                        "client_secret": env["CLIENT_SECRET"], "code_verifier": verifier})
    rt = j.get("refresh_token")
    if rt is None:
        raise SystemExit("no refresh token issued")
    if mode == "conforming":
        token("refresh-with-secret", {"grant_type": "refresh_token", "refresh_token": rt, "client_id": env["CLIENT_ID"], "client_secret": env["CLIENT_SECRET"]})
    else:
        token("refresh-without-secret", {"grant_type": "refresh_token", "refresh_token": rt, "client_id": env["CLIENT_ID"]})
    return {"mode": mode, "steps": steps}


def main():
    envf, jar, model, label, as_port, mode, n = sys.argv[1:8]
    env = json.load(open(envf))
    run = os.path.join(HERE, "runs", f"{label}-{mode}-{n}")
    os.makedirs(run)
    json.dump(config(int(as_port)), open(os.path.join(run, "config.json"), "w"), indent=1)
    log = open(os.path.join(os.path.dirname(envf), f"proxy-{label}-{mode}-{n}.log"), "w")
    proxy = subprocess.Popen(["java", "-cp", jar, "eu.fbk.msclogger.StandaloneProxy", "config.json"], cwd=run, stdout=log, stderr=subprocess.STDOUT)
    try:
        for _ in range(150):
            if port_open(UA) and port_open(CL):
                break
            time.sleep(0.1)
        else:
            raise SystemExit("proxy did not start")
        summary = drive(env, int(as_port), mode)
        json.dump(summary, open(os.path.join(run, "driver-summary.json"), "w"))
        time.sleep(1.0)
    finally:
        proxy.terminate(); proxy.wait(timeout=20); log.close()
        for _ in range(50):
            if not port_open(UA):
                break
            time.sleep(0.1)
    ev = open(os.path.join(run, "events.jsonl")).read()
    assert env["CLIENT_SECRET"] not in ev and env["USER_PW"] not in ev and "eyJ" not in ev, "a secret reached the event log"
    subprocess.run(["java", "-cp", jar, "eu.fbk.msclogger.conformance.Checker", model, "events.jsonl", "--json", "checker-report.json"],
                   cwd=run, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    rep = json.load(open(os.path.join(run, "checker-report.json")))[0]
    print(os.path.basename(run), summary["steps"][-1], sorted({v["code"] for v in rep.get("violations", [])}),
          {c["id"]: c["status"] for c in rep["constraints"] if c["id"] in ("I14", "I15", "I16")}, flush=True)


if __name__ == "__main__":
    main()
