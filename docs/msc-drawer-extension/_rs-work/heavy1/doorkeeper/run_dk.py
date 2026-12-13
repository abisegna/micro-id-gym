#!/usr/bin/env python3
"""One MSC run of the doorkeeper-openid_connect case (GHSA-m6vc-f87m-cc2h / CVE-2026-44476, requirement I17).
A DCR-registered client (DCR response advertises client_secret_basic/post and, on the affected release, returns a
client_secret) redeems its authorization code with client_id only and no client_secret.
Reconstruction (**): the advisory PoC uses grant_type=client_credentials; the shipped model is the
authorization-code flow (reference-oidc-idp-code.json), so I17 (a client issued credentials must authenticate the
authorization_code request) is exercised on the auth-code flow instead.
usage: run_dk.py <jar> <refmodel> <label> <app_port> <mode> <n> <outdir>"""
import base64, json, os, re, secrets, socket, subprocess, sys, time, urllib.error, urllib.request, urllib.parse
UA, CL = 13060, 13061

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None

def call(op, url, data=None, headers=None, method=None):
    r = urllib.request.Request(url, data=data, headers=headers or {}, method=method or ("POST" if data is not None else "GET"))
    try:
        x = op.open(r, timeout=30); return x.status, x.headers, x.read().decode("utf8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode("utf8", "replace")

def config(app_port):
    base = f"localhost:{app_port}"
    form = ["application/x-www-form-urlencoded"]
    return {"protocol": "OIDC", "sessionId": "heavy1-doorkeeper", "webapp": "", "eventLog": "events.jsonl",
            "keepAnomalous": True, "defaultSource": "User-Agent", "listeners": {str(UA): "User-Agent", str(CL): "Client"},
            "endpoints": [{"actor": "AS", "host": base, "path": "/oauth/authorize", "methods": ["GET"]},
                          {"actor": "AS", "host": base, "path": "/oauth/token", "methods": ["POST"], "contentTypes": form}],
            "labels": [{"label": "AuthRequest", "generic": "Request", "path": "/oauth/authorize",
                        "mandatoryParams": ["response_type", "client_id", "redirect_uri"]},
                       {"label": "AuthResponse", "generic": "Response", "path": "/oauth/authorize", "requiredParams": ["Location"]},
                       {"label": "TokenRequest", "generic": "Request", "path": "/oauth/token", "mandatoryParams": ["grant_type"]},
                       {"label": "TokenResponse", "generic": "Response", "path": "/oauth/token", "mandatoryParams": ["access_token"]}],
            "redact": ["code", "access_token", "id_token", "refresh_token", "client_secret", "client_assertion", "code_verifier", "token"],
            "metadata": ["response_type", "client_id", "redirect_uri", "scope", "state", "code", "grant_type",
                         "client_secret", "client_assertion", "client_assertion_type", "authenticated_client",
                         "Authorization", "access_token", "refresh_token", "token_type", "error", "error_description", "Location"]}

def port_open(p):
    s = socket.socket(); s.settimeout(0.3)
    try:
        s.connect(("127.0.0.1", p)); return True
    except OSError:
        return False
    finally:
        s.close()

def register(app):
    body = json.dumps({"client_name": "c", "redirect_uris": [f"http://localhost:{app}/cb"], "scope": "openid"}).encode()
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    st, h, b = call(direct, f"http://localhost:{app}/oauth/registration", body, {"Content-Type": "application/json"})
    d = json.loads(b)
    return d["client_id"], d.get("client_secret", "")

def flow(app, cid, csec, mode, steps):
    base = f"http://localhost:{app}"
    redirect = base + "/cb"
    ua = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{UA}"}), NoRedirect())
    cl = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{CL}"}), NoRedirect())
    q = urllib.parse.urlencode({"response_type": "code", "client_id": cid, "redirect_uri": redirect, "scope": "openid", "state": secrets.token_hex(6)})
    st, h, _ = call(ua, base + "/oauth/authorize?" + q)
    loc = h.get("Location", "")
    m = re.search(r"[?&]code=([^&]+)", loc)
    steps.append(["authorize", st, "code" if m else "no_code"])
    if not m:
        return
    code = urllib.parse.unquote(m.group(1))
    fields = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect, "client_id": cid}
    if mode == "conforming":
        fields["client_secret"] = csec
    st, _, b = call(cl, base + "/oauth/token", urllib.parse.urlencode(fields).encode(), {"Content-Type": "application/x-www-form-urlencoded"})
    try:
        err = json.loads(b).get("error", "")
    except ValueError:
        err = ""
    steps.append(["token-" + mode, st, "token" if '"access_token"' in b else "no_token", err])

def main():
    jar, refmodel, label, app, mode, n, outdir = sys.argv[1:8]
    jar = os.path.abspath(jar); refmodel = os.path.abspath(refmodel)
    run = os.path.join(outdir, f"{label}-{mode}-{n}")
    os.makedirs(run, exist_ok=True)
    cid, csec = register(int(app))
    model = json.load(open(refmodel))
    for c in model["constraints"]:
        if c["id"] in ("C1", "I1"):
            c["values"] = [f"http://localhost:{app}/cb"]
        if c["id"] == "I17":
            c["clients"] = [cid]
    json.dump(model, open(os.path.join(run, "model.json"), "w"), indent=1)
    json.dump(config(int(app)), open(os.path.join(run, "config.json"), "w"), indent=1)
    json.dump({"client_id": cid, "client_secret_issued": bool(csec)}, open(os.path.join(run, "dcr.json"), "w"))
    log = open(os.path.join(run, "proxy.log"), "w")
    proxy = subprocess.Popen(["java", "-cp", jar, "eu.fbk.msclogger.StandaloneProxy", "config.json"], cwd=run, stdout=log, stderr=subprocess.STDOUT)
    try:
        for _ in range(150):
            if port_open(UA) and port_open(CL):
                break
            time.sleep(0.1)
        else:
            raise SystemExit("proxy did not start")
        steps = []
        flow(int(app), cid, csec, mode, steps)
        json.dump({"mode": mode, "steps": steps}, open(os.path.join(run, "driver-summary.json"), "w"))
        time.sleep(1.0)
    finally:
        proxy.terminate(); proxy.wait(timeout=20); log.close()
        for _ in range(50):
            if not port_open(UA):
                break
            time.sleep(0.1)
    subprocess.run(["java", "-cp", jar, "eu.fbk.msclogger.conformance.Checker", "model.json", "events.jsonl", "--json", "checker-report.json"],
                   cwd=run, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    rep = json.load(open(os.path.join(run, "checker-report.json")))[0]
    print(os.path.basename(run), steps, sorted({v["code"] for v in rep.get("violations", [])}),
          {c["id"]: c["status"] for c in rep["constraints"] if c["id"] == "I17"}, flush=True)

if __name__ == "__main__":
    main()
