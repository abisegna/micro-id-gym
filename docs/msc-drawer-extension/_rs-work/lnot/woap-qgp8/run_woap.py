#!/usr/bin/env python3
"""One run of the workers-oauth-provider PKCE-downgrade case (GHSA-qgp8-v765-qxx9 / CVE-2025-4144).
Deployment: @cloudflare/workers-oauth-provider run under `wrangler dev --local` (real workerd), one public
client (tokenEndpointAuthMethod 'none'). The default handler auto-approves the authorization (no UI), so the
flow is deterministic. authorize -> User-Agent listener; token -> Client listener.
conforming: full PKCE (authorize with code_challenge S256, token with the matching code_verifier).
attack (the advisory's downgrade): authorize WITHOUT code_challenge, token request WITH a code_verifier.
0.0.4 ignores the verifier and issues a token; 0.0.5 rejects it (code_verifier provided for a non-PKCE flow).
usage: run_woap.py <jar> <model> <label> <op_port> <mode> <n> <client_id>"""
import base64, hashlib, json, os, re, socket, subprocess, sys, time
import urllib.error, urllib.parse, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__))
UA, CL = 12913, 12914
REDIRECT = "http://localhost:12919/cb"
VER = "msc-verifier-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def op(port):
    return urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{port}"}), NoRedirect())


def call(o, url, data=None):
    r = urllib.request.Request(url, data=data, headers={"Content-Type": "application/x-www-form-urlencoded"} if data else {},
                               method="POST" if data is not None else "GET")
    try:
        x = o.open(r, timeout=30); return x.status, x.headers, x.read().decode("utf8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode("utf8", "replace")


def config(op_port):
    base = f"localhost:{op_port}"
    form = ["application/x-www-form-urlencoded"]
    return {"protocol": "OIDC", "sessionId": "lnot-woap", "webapp": "", "eventLog": "events.jsonl",
            "keepAnomalous": True, "defaultSource": "User-Agent", "listeners": {str(UA): "User-Agent", str(CL): "Client"},
            "endpoints": [{"actor": "AS", "host": base, "path": "/authorize", "methods": ["GET"]},
                          {"actor": "AS", "host": base, "path": "/token", "methods": ["POST"], "contentTypes": form}],
            "labels": [{"label": "AuthRequest", "generic": "Request", "path": "/authorize",
                        "mandatoryParams": ["response_type", "client_id", "redirect_uri"]},
                       {"label": "AuthResponse", "generic": "Response", "path": "/authorize", "requiredParams": ["Location"]},
                       {"label": "TokenRequest", "generic": "Request", "path": "/token", "mandatoryParams": ["grant_type"]},
                       {"label": "TokenResponse", "generic": "Response", "path": "/token", "mandatoryParams": ["access_token"]}],
            "redact": ["code", "access_token", "id_token", "refresh_token", "code_verifier", "token"],
            "metadata": ["response_type", "client_id", "redirect_uri", "scope", "state", "code", "grant_type",
                         "code_challenge", "code_challenge_method", "code_verifier", "access_token", "refresh_token",
                         "token_type", "error", "error_description", "Location"]}


def port_open(port):
    s = socket.socket(); s.settimeout(0.3)
    try:
        s.connect(("127.0.0.1", port)); return True
    except OSError:
        return False
    finally:
        s.close()


def flow(op_port, cid, mode):
    base = f"http://localhost:{op_port}"
    chal = base64.urlsafe_b64encode(hashlib.sha256(VER.encode()).digest()).rstrip(b"=").decode()
    params = {"response_type": "code", "client_id": cid, "redirect_uri": REDIRECT, "scope": "read", "state": "s-" + mode}
    if mode == "conforming":
        params.update({"code_challenge": chal, "code_challenge_method": "S256"})
    st, h, _ = call(op(UA), base + "/authorize?" + urllib.parse.urlencode(params))
    m = re.search(r"[?&]code=([^&]+)", h.get("Location", ""))
    steps = [["authorize", st, "code" if m else "no_code"]]
    if not m:
        return {"mode": mode, "steps": steps}
    code = urllib.parse.unquote(m.group(1))
    fields = {"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT, "client_id": cid, "code_verifier": VER}
    st, _, b = call(op(CL), base + "/token", urllib.parse.urlencode(fields).encode())
    try:
        err = json.loads(b).get("error", "")
    except ValueError:
        err = ""
    steps.append(["token", st, "token_issued" if '"access_token"' in b else "no_token", err])
    return {"mode": mode, "steps": steps}


def main():
    jar, model, label, op_port, mode, n, cid = sys.argv[1:8]
    jar = os.path.abspath(jar); model = os.path.abspath(model)
    run = os.path.join(HERE, "runs", f"{label}-{mode}-{n}")
    os.makedirs(run, exist_ok=True)
    json.dump(config(int(op_port)), open(os.path.join(run, "config.json"), "w"), indent=1)
    log = open(os.path.join(run, "proxy.log"), "w")
    proxy = subprocess.Popen(["java", "-cp", jar, "eu.fbk.msclogger.StandaloneProxy", "config.json"], cwd=run, stdout=log, stderr=subprocess.STDOUT)
    try:
        for _ in range(150):
            if port_open(UA) and port_open(CL):
                break
            time.sleep(0.1)
        else:
            raise SystemExit("proxy did not start")
        summary = flow(int(op_port), cid, mode)
        json.dump(summary, open(os.path.join(run, "driver-summary.json"), "w"))
        time.sleep(1.0)
    finally:
        proxy.terminate(); proxy.wait(timeout=20); log.close()
    subprocess.run(["java", "-cp", jar, "eu.fbk.msclogger.conformance.Checker", model, "events.jsonl", "--json", "checker-report.json"],
                   cwd=run, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    rep = json.load(open(os.path.join(run, "checker-report.json")))[0]
    print(os.path.basename(run), summary["steps"][-1], sorted({v["code"] for v in rep.get("violations", [])}),
          {c["id"]: c["status"] for c in rep["constraints"] if c["id"] in ("I8", "I9")}, flush=True)


if __name__ == "__main__":
    main()
