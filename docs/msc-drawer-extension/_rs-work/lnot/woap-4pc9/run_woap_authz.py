#!/usr/bin/env python3
"""One run of the workers-oauth-provider redirect_uri case (GHSA-4pc9-x2fx-p7vj / CVE-2025-4143).
Only the authorization step is exercised (model reference-oidc-idp-authz.json: T1 AuthRequest, T2 AuthResponse).
conforming: authorize with the registered redirect_uri -> code to the registered URI.
attack: authorize with a redirect_uri NOT registered for the client. 0.0.4 does not validate it at the
authorize endpoint and redirects the code to the attacker URI (I1 violated); 0.0.5 rejects at parseAuthRequest.
usage: run_woap_authz.py <jar> <model> <label> <op_port> <mode> <n> <client_id>"""
import json, os, re, socket, subprocess, sys, time
import urllib.error, urllib.parse, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__))
UA = 12913
REG = "http://localhost:12919/cb"
EVIL = "http://localhost:12939/attacker-cb"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def op(port):
    return urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{port}"}), NoRedirect())


def call(o, url):
    try:
        x = o.open(urllib.request.Request(url), timeout=30); return x.status, x.headers, x.read().decode("utf8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode("utf8", "replace")


def config(op_port):
    base = f"localhost:{op_port}"
    return {"protocol": "OIDC", "sessionId": "lnot-woap-authz", "webapp": "", "eventLog": "events.jsonl",
            "keepAnomalous": True, "defaultSource": "User-Agent", "listeners": {str(UA): "User-Agent"},
            "endpoints": [{"actor": "AS", "host": base, "path": "/authorize", "methods": ["GET"]}],
            "labels": [{"label": "AuthRequest", "generic": "Request", "path": "/authorize",
                        "mandatoryParams": ["response_type", "client_id", "redirect_uri"]},
                       {"label": "AuthResponse", "generic": "Response", "path": "/authorize", "requiredParams": ["Location"]}],
            "redact": ["code", "access_token", "id_token"],
            "metadata": ["response_type", "client_id", "redirect_uri", "scope", "state", "code", "error",
                         "error_description", "Location"]}


def port_open(port):
    s = socket.socket(); s.settimeout(0.3)
    try:
        s.connect(("127.0.0.1", port)); return True
    except OSError:
        return False
    finally:
        s.close()


def main():
    jar, model, label, op_port, mode, n, cid = sys.argv[1:8]
    jar = os.path.abspath(jar); model = os.path.abspath(model)
    run = os.path.join(HERE, "runs", f"{label}-{mode}-{n}")
    os.makedirs(run, exist_ok=True)
    json.dump(config(int(op_port)), open(os.path.join(run, "config.json"), "w"), indent=1)
    log = open(os.path.join(run, "proxy.log"), "w")
    proxy = subprocess.Popen(["java", "-cp", jar, "eu.fbk.msclogger.StandaloneProxy", "config.json"], cwd=run, stdout=log, stderr=subprocess.STDOUT)
    steps = []
    try:
        for _ in range(150):
            if port_open(UA):
                break
            time.sleep(0.1)
        else:
            raise SystemExit("proxy did not start")
        ru = REG if mode == "conforming" else EVIL
        q = urllib.parse.urlencode({"response_type": "code", "client_id": cid, "redirect_uri": ru, "scope": "read", "state": "s-" + mode})
        st, h, _ = call(op(UA), f"http://localhost:{op_port}/authorize?" + q)
        loc = h.get("Location", "")
        m = re.search(r"[?&]code=([^&]+)", loc)
        steps.append([mode, st, "code->" + (loc.split("?")[0] if m else "no_code"), bool(m)])
        json.dump({"mode": mode, "steps": steps, "redirect_uri": ru, "location": loc[:80]}, open(os.path.join(run, "driver-summary.json"), "w"))
        time.sleep(1.0)
    finally:
        proxy.terminate(); proxy.wait(timeout=20); log.close()
    subprocess.run(["java", "-cp", jar, "eu.fbk.msclogger.conformance.Checker", model, "events.jsonl", "--json", "checker-report.json"],
                   cwd=run, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    rep = json.load(open(os.path.join(run, "checker-report.json")))[0]
    print(os.path.basename(run), steps, sorted({v["code"] for v in rep.get("violations", [])}),
          {c["id"]: c["status"] for c in rep["constraints"] if c["id"] in ("C1", "I1")}, flush=True)


if __name__ == "__main__":
    main()
