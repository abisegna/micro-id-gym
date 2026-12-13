#!/usr/bin/env python3
"""One run of the fosite A9 case (CVE-2020-15222, I19): Logger proxy + authorize/token + Checker.
The deployment (scratch fositebuild/) is a minimal fosite auth server with one private_key_jwt client; its
public JWKS is served at /jwks. The /authorize endpoint issues a code with a fixed session (no login UI); the
client authenticates at /token with a signed JWT client_assertion (RFC 7523 / OIDC Core private_key_jwt).

Conforming: one authorization-code flow, the client_assertion carrying a fresh unique jti.
Attack (the advisory's condition, reconstruction): the SAME jti is presented on the client_assertion of two
token requests (two codes, same authorization session via a shared state). CVE-2020-15222: fosite < 0.31.0 does
not enforce jti uniqueness, so both requests are answered with tokens (I19 violated); 0.31.0 rejects the reuse.
usage: run_fosite.py <logger jar> <model.json> <label> <as_port> <mode> <n> <privpem>
Authorize -> User-Agent listener; token requests -> Client listener."""
import base64, json, os, re, secrets, socket, subprocess, sys, time
import urllib.error, urllib.request, urllib.parse
HERE = os.path.dirname(os.path.abspath(__file__))
UA, CL = 12222, 12223
CID = "msc-pkjwt-client"
REDIRECT = "http://localhost:12229/cb"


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


def opener(port):
    return urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{port}"}), NoRedirect())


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
    return {"protocol": "OIDC", "sessionId": "runA9-fosite", "webapp": "", "eventLog": "events.jsonl",
            "keepAnomalous": True, "defaultSource": "User-Agent", "listeners": {str(UA): "User-Agent", str(CL): "Client"},
            "endpoints": [{"actor": "AS", "host": base, "path": "/authorize", "methods": ["GET"]},
                          {"actor": "AS", "host": base, "path": "/token", "methods": ["POST"], "contentTypes": form}],
            "labels": [{"label": "AuthRequest", "generic": "Request", "path": "/authorize",
                        "mandatoryParams": ["response_type", "client_id", "redirect_uri"]},
                       {"label": "AuthResponse", "generic": "Response", "path": "/authorize", "requiredParams": ["Location"]},
                       {"label": "TokenRequest", "generic": "Request", "path": "/token", "mandatoryParams": ["grant_type"]},
                       {"label": "TokenResponse", "generic": "Response", "path": "/token", "mandatoryParams": ["access_token"]}],
            "redact": ["code", "access_token", "id_token", "refresh_token", "client_secret", "client_assertion", "code_verifier", "token"],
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


def one_flow(as_port, priv, state, jti, steps, tag):
    base = f"http://localhost:{as_port}"
    aud = f"http://localhost:{as_port}/token"
    ua, cl = opener(UA), opener(CL)
    q = urllib.parse.urlencode({"response_type": "code", "client_id": CID, "redirect_uri": REDIRECT, "scope": "photos", "state": state})
    st, h, _ = call(ua, base + "/authorize?" + q)
    loc = h.get("Location", "")
    m = re.search(r"[?&]code=([^&]+)", loc)
    steps.append([tag + "-authorize", st, "code" if m else "no_code"])
    if not m:
        return
    code = urllib.parse.unquote(m.group(1))
    ca = sign_assertion(priv, aud, jti)
    fields = {"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT, "client_id": CID,
              "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion": ca}
    st, _, b = call(cl, base + "/token", urllib.parse.urlencode(fields).encode(), {"Content-Type": "application/x-www-form-urlencoded"})
    try:
        err = json.loads(b).get("error", "")
    except ValueError:
        err = ""
    steps.append([tag + "-token", st, "token_issued" if '"access_token"' in b else "no_token", err])


def drive(as_port, priv, mode):
    steps = []
    if mode == "conforming":
        one_flow(as_port, priv, secrets.token_hex(8), "jti-" + secrets.token_hex(8), steps, "c")
    else:  # attack: same state (one session), same jti on two token requests
        state = secrets.token_hex(8)
        jti = "jti-reuse-" + secrets.token_hex(6)
        one_flow(as_port, priv, state, jti, steps, "a1")
        one_flow(as_port, priv, state, jti, steps, "a2")
    return {"mode": mode, "steps": steps}


def main():
    jar, model, label, as_port, mode, n, priv = sys.argv[1:8]
    jar = os.path.abspath(jar); model = os.path.abspath(model); priv = os.path.abspath(priv)
    run = os.path.join(HERE, "runs", f"{label}-{mode}-{n}")
    os.makedirs(run, exist_ok=True)
    json.dump(config(int(as_port)), open(os.path.join(run, "config.json"), "w"), indent=1)
    log = open(os.path.join(run, "proxy.log"), "w")
    proxy = subprocess.Popen(["java", "-cp", jar, "eu.fbk.msclogger.StandaloneProxy", "config.json"], cwd=run, stdout=log, stderr=subprocess.STDOUT)
    try:
        for _ in range(150):
            if port_open(UA) and port_open(CL):
                break
            time.sleep(0.1)
        else:
            raise SystemExit("proxy did not start")
        summary = drive(int(as_port), priv, mode)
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
    print(os.path.basename(run), summary["steps"][-1], sorted({v["code"] for v in rep.get("violations", [])}),
          {c["id"]: c["status"] for c in rep["constraints"] if c["id"] in ("I19", "I14", "I2b")}, flush=True)


if __name__ == "__main__":
    main()
