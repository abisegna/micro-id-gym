#!/usr/bin/env python3
"""nr6 g6 - one run against a Cloudreve v4 release (GHSA-vgj4-345g-jcf8). Drives the Cloudreve OAuth2 authorization-code
flow out of band (login, consent with scope=openid, token exchange with the built-in confidential desktop client),
then PRESENTS the issued OAuth access token as 'Authorization: Bearer' to a Cloudreve API route THROUGH the MSC Logger
proxy, then runs the Checker. Only the presentation goes through the proxy.

  cell=conforming : GET /api/v4/session/oauth/userinfo   (covered by the openid scope: served on both releases)
  cell=attack     : GET /api/v4/user/setting             (requires a higher scope than openid)

usage: cloudreve_run.py <scratch> <jar> <model.json> <out dir> <base url> <client guid> <client secret file> <cell> <ua port>
The session token, OAuth token and client secret never reach a repository file; the run aborts if one is in events.jsonl."""
import base64, hashlib, json, os, secrets, socket, subprocess, sys, time
import urllib.error, urllib.parse, urllib.request

EMAIL = "nr6user@example.invalid"


def direct(path, base, data=None, form=False, bearer=None, method=None):
    hdr = {"Authorization": "Bearer " + bearer} if bearer else {}
    body = None
    if data is not None:
        body = urllib.parse.urlencode(data).encode() if form else json.dumps(data).encode()
        hdr["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
    r = urllib.request.Request(base + path, data=body, headers=hdr, method=method or ("POST" if data is not None else "GET"))
    op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        resp = op.open(r, timeout=25); return resp.status, resp.read().decode("utf8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf8", "replace")


def config(host, ua):
    return {"protocol": "OIDC", "sessionId": "nr6g6-cloudreve", "webapp": "", "eventLog": "events.jsonl", "keepAnomalous": True,
            "defaultSource": "User-Agent", "listeners": {str(ua): "Client"},
            "endpoints": [{"actor": "RS", "host": host, "path": "/api/v4/*"}],
            "labels": [{"label": "ResourceRequest", "generic": "Request", "path": "/api/v4/*"}],
            "metadata": ["code", "msg", "error", "WWW-Authenticate"],
            "presentedTokens": {"bearer": True, "cookies": [], "headers": [], "params": [], "actors": ["RS"], "jwks": []}}


def port_open(p):
    s = socket.socket(); s.settimeout(0.3)
    try:
        s.connect(("127.0.0.1", p)); return True
    except OSError:
        return False
    finally:
        s.close()


def main():
    scratch, jar, model, out, base, guid, secfile, cell, ua = sys.argv[1:10]
    ua = int(ua)
    os.makedirs(out)
    host = base.split("//", 1)[1]
    json.dump(config(host, ua), open(os.path.join(out, "config.json"), "w"), indent=1)
    pw = open(os.path.join(scratch, "user.pw")).read().strip()
    sec = open(secfile).read().strip()
    # out of band: session login, consent (scope openid), token exchange
    _, lr = direct("/api/v4/session/token", base, data={"email": EMAIL, "password": pw})
    at = json.loads(lr)["data"]["token"]["access_token"]
    ver = secrets.token_urlsafe(32)
    chal = base64.urlsafe_b64encode(hashlib.sha256(ver.encode()).digest()).rstrip(b"=").decode()
    _, cr = direct("/api/v4/session/oauth/consent", base, data={"client_id": guid, "response_type": "code",
                   "redirect_uri": "/callback/desktop", "state": "nr6", "scope": "openid",
                   "code_challenge": chal, "code_challenge_method": "S256"}, bearer=at)
    code = json.loads(cr)["data"]["code"]
    _, tr = direct("/api/v4/session/oauth/token", base, data={"grant_type": "authorization_code", "code": code,
                   "client_id": guid, "client_secret": sec, "redirect_uri": "/callback/desktop", "code_verifier": ver}, form=True, bearer=at)
    oat = json.loads(tr)["access_token"]
    pad = lambda s: s + "=" * (-len(s) % 4)
    claim_names = sorted(json.loads(base64.urlsafe_b64decode(pad(oat.split(".")[1]))).keys())
    summary = {"cell": cell, "oauth_consent_scope": "openid", "oauth_token_claim_names": claim_names, "steps": []}
    log = open(os.path.join(scratch, "proxy-" + os.path.basename(out) + "-" + os.urandom(3).hex() + ".log"), "w")
    proxy = subprocess.Popen(["java", "-Xmx96m", "-cp", jar, "eu.fbk.msclogger.StandaloneProxy", "config.json"], cwd=out, stdout=log, stderr=subprocess.STDOUT)
    try:
        for _ in range(150):
            if port_open(ua):
                break
            time.sleep(0.1)
        else:
            raise SystemExit("proxy did not start")
        op = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{ua}"}))
        path = "/api/v4/session/oauth/userinfo" if cell == "conforming" else "/api/v4/user/setting"
        req = urllib.request.Request(base + path, headers={"Authorization": "Bearer " + oat}, method="GET")
        try:
            resp = op.open(req, timeout=25); st, b = resp.status, resp.read().decode("utf8", "replace")
        except urllib.error.HTTPError as e:
            st, b = e.code, e.read().decode("utf8", "replace")
        try:
            jcode = json.loads(b).get("code")
        except Exception:
            jcode = "n/a"
        summary["steps"].append([f"GET {path} (Bearer OAuth openid token)", st, "json_code=" + str(jcode)])
        time.sleep(1.0)
    finally:
        proxy.terminate(); proxy.wait(timeout=20); log.close()
        json.dump(summary, open(os.path.join(out, "driver-summary.json"), "w"), indent=1)
    ev = open(os.path.join(out, "events.jsonl")).read()
    for name, s in (("oauth token", oat), ("session token", at), ("client secret", sec), ("password", pw)):
        if s and s in ev:
            os.rename(os.path.join(out, "events.jsonl"), os.path.join(scratch, "LEAK-" + os.path.basename(out) + ".jsonl"))
            raise SystemExit(f"{name} in events.jsonl")
    subprocess.run(["java", "-cp", jar, "eu.fbk.msclogger.conformance.Checker", os.path.abspath(model), "events.jsonl", "--json", "checker-report.json"],
                   cwd=out, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    rep = json.load(open(os.path.join(out, "checker-report.json")))[0]
    print(os.path.basename(out), summary["steps"][-1], sorted({v["code"] for v in rep.get("violations", [])}), flush=True)


if __name__ == "__main__":
    main()
