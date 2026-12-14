#!/usr/bin/env python3
"""One full MSC run of the better-auth race case (GHSA-7w99-5wm4-3g79 / CVE-2026-53518, I14) with the
MSC Logger StandaloneProxy either in its default mode or in the opt-in NON-SERIALIZED PROXY MODE
(option --no-serialize). Same driver as race7w/scripts/run_full.py; only the ports, the proxy mode
argument and the output folder differ.

conforming: sign-up, authorize, ONE authorization_code token request.
attack: sign-up, authorize, then N token requests that present the SAME code, each on its own TCP
connection to the Client listener of the proxy, all released together by a barrier.

usage: run_ns.py <env.json> <jar> <model.json> <label> <mode> <N> <default|nonserialized> <runs dir>
Secrets come from env.json and are never written into run artifacts."""
import base64, hashlib, http.cookiejar, json, os, re, secrets, socket, subprocess, sys, threading, time
import urllib.error, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
AS_PORT = 13975
REDIRECT = "http://localhost:13979/cb"
UA, CL = 13976, 13977
PROXY_MODES = {"default": [], "nonserialized": ["--no-serialize"]}
PROXY_MODE_NAMES = {"default": "default proxy mode (serialized)", "nonserialized": "non-serialized proxy mode"}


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


def config():
    base = f"localhost:{AS_PORT}"
    form = ["application/x-www-form-urlencoded"]
    return {"protocol": "OIDC", "sessionId": "betterauth-nonser", "webapp": "", "eventLog": "events.jsonl",
            "keepAnomalous": True, "defaultSource": "User-Agent", "listeners": {str(UA): "User-Agent", str(CL): "Client"},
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


def drive(env, mode, n):
    base = f"http://localhost:{AS_PORT}"
    ua = opener(UA, http.cookiejar.CookieJar())
    steps = []
    email = "u" + secrets.token_hex(5) + "@example.invalid"
    st, _, _ = call(ua, base + "/api/auth/sign-up/email", json.dumps({"email": email, "password": env["USER_PW"], "name": "U"}).encode(),
                    {"Content-Type": "application/json", "Origin": base})
    steps.append(["sign-up", st])
    verifier = secrets.token_urlsafe(32)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    q = urllib.parse.urlencode({"client_id": env["CLIENT_ID"], "redirect_uri": REDIRECT, "response_type": "code", "scope": "openid",
                                "state": secrets.token_hex(8), "code_challenge": challenge, "code_challenge_method": "S256"})
    st, h, _ = call(ua, base + "/api/auth/oauth2/authorize?" + q)
    steps.append(["authorize", st])
    loc = h.get("Location") or h.get("location") or ""
    code = urllib.parse.unquote(re.search(r"[?&]code=([^&]+)", loc).group(1))
    fields = {"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT, "client_id": env["CLIENT_ID"],
              "client_secret": env["CLIENT_SECRET"], "code_verifier": verifier}
    body = urllib.parse.urlencode(fields).encode()
    hdr = {"Content-Type": "application/x-www-form-urlencoded"}

    def one_token(idx, results, barrier=None):
        cl = opener(CL)
        if barrier is not None:
            barrier.wait()
        st, _, b = call(cl, base + "/api/auth/oauth2/token", body, hdr)
        try:
            j = json.loads(b)
        except ValueError:
            j = {}
        results[idx] = [st, "token_issued" if "access_token" in j else "no_token", j.get("error", "")]

    # Raw proxied token request: absolute-URI request line so the Logger CL listener (an HTTP
    # forward proxy) forwards it to the AS; one request per pre-opened TCP connection, all released
    # together by a barrier for a true simultaneous burst (no client-side serialization).
    reqline = ("POST %s/api/auth/oauth2/token HTTP/1.1\r\nHost: localhost:%d\r\n"
               "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n"
               "Connection: close\r\n\r\n" % (base, AS_PORT, len(body))).encode() + body

    def one_raw(idx, results, barrier):
        s = socket.create_connection(("127.0.0.1", CL), timeout=30)
        barrier.wait()
        s.sendall(reqline)
        data = b""
        try:
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
        except OSError:
            pass
        s.close()
        txt = data.decode("utf8", "replace")
        results[idx] = ["raw", "token_issued" if '"access_token"' in txt else "no_token", ""]

    if mode == "conforming":
        res = {}
        one_token(0, res)
        steps.append(["token", res[0][0], res[0][1], res[0][2]])
        issued = 1 if res[0][1] == "token_issued" else 0
    else:  # attack: N concurrent token requests presenting the SAME code (raw sockets, barrier)
        res = {}
        barrier = threading.Barrier(n)
        socks_ready = []
        ts = [threading.Thread(target=one_raw, args=(i, res, barrier)) for i in range(n)]
        t0 = time.time()
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        dt = time.time() - t0
        issued = sum(1 for i in range(n) if res[i][1] == "token_issued")
        steps.append(["token-burst", {"N": n, "elapsed_s": round(dt, 3), "tokens_issued": issued,
                                       "codes": sorted({r[0] for r in res.values()})}])
    return {"mode": mode, "N": n, "tokens_issued": issued, "steps": steps}


def main():
    envf, jar, model, label, mode, n, pmode, runs = sys.argv[1:9]
    assert pmode in PROXY_MODES
    n = int(n)
    jar = os.path.abspath(jar); model = os.path.abspath(model)
    env = json.load(open(envf))
    run = os.path.join(os.path.abspath(runs), pmode, f"{label}-{mode}-{n}")
    os.makedirs(run, exist_ok=True)
    for f in ("events.jsonl", "checker-report.json"):
        if os.path.exists(os.path.join(run, f)):
            os.remove(os.path.join(run, f))
    json.dump(config(), open(os.path.join(run, "config.json"), "w"), indent=1)
    log = open(os.path.join(run, "proxy.log"), "w")
    proxy = subprocess.Popen(["java", "-cp", jar, "eu.fbk.msclogger.StandaloneProxy", "config.json"] + PROXY_MODES[pmode],
                             cwd=run, stdout=log, stderr=subprocess.STDOUT)
    try:
        for _ in range(150):
            if port_open(UA) and port_open(CL):
                break
            time.sleep(0.1)
        else:
            raise SystemExit("proxy did not start")
        summary = drive(env, mode, n)
        summary = dict({"proxy_mode": PROXY_MODE_NAMES[pmode], "proxy_options": PROXY_MODES[pmode]}, **summary)
        json.dump(summary, open(os.path.join(run, "driver-summary.json"), "w"), indent=1)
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
    i14 = {c["id"]: c["status"] for c in rep["constraints"] if c["id"] == "I14"}
    print(json.dumps({"proxy_mode": PROXY_MODE_NAMES[pmode], "run": os.path.basename(run), "tokens_issued": summary["tokens_issued"],
                      "I14": i14.get("I14"), "violations": sorted({v["code"] for v in rep.get("violations", [])})}), flush=True)


if __name__ == "__main__":
    main()
