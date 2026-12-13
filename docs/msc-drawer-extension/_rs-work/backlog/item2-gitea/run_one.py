#!/usr/bin/env python3
"""One run: Logger proxy (User-Agent and Client listeners) + driver + Checker.
usage: run_one.py <scratch dir> <logger jar> <model.json> <label> <as_port> <mode> <n> <ua_port> <client_port> <wait_s>
Writes runs/<label>-<mode>-<n>/{config.json, events.jsonl, checker-report.json, driver-summary.json}; a new
confidential OAuth2 application is registered for the run (redirect URI http://localhost:11319/cb, never contacted).
The password of the test user and the client secret stay in the scratch directory."""
import base64, json, os, socket, subprocess, sys, time, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__))
REDIRECT = "http://localhost:11319/cb"
USER = "msc-backlog"


def config(as_port, ua, cl):
    base = f"localhost:{as_port}"
    form = ["application/x-www-form-urlencoded"]
    return {"protocol": "OIDC", "sessionId": "backlog-gitea", "webapp": "", "eventLog": "events.jsonl", "keepAnomalous": True,
            "defaultSource": "User-Agent", "listeners": {str(ua): "User-Agent", str(cl): "Client"},
            "endpoints": [{"actor": "AS", "host": base, "path": "/user/login", "methods": ["GET"]},
                          {"actor": "AS", "host": base, "path": "/user/login", "methods": ["POST"], "contentTypes": form},
                          {"actor": "AS", "host": base, "path": "/login/oauth/authorize", "methods": ["GET"]},
                          {"actor": "AS", "host": base, "path": "/login/oauth/grant", "methods": ["POST"], "contentTypes": form},
                          {"actor": "AS", "host": base, "path": "/login/oauth/access_token", "methods": ["POST"], "contentTypes": form}],
            "labels": [{"label": "LoginInit", "generic": "Request", "path": "/user/login"},
                       {"label": "AuthRequest", "generic": "Request", "path": "/login/oauth/authorize",
                        "mandatoryParams": ["response_type", "client_id", "redirect_uri"]},
                       {"label": "AuthResponse", "generic": "Response", "path": "/login/oauth/grant", "requiredParams": ["code"]},
                       {"label": "AuthResponse", "generic": "Response", "path": "/login/oauth/authorize", "requiredParams": ["code"]},
                       {"label": "TokenRequest", "generic": "Request", "path": "/login/oauth/access_token", "mandatoryParams": ["grant_type"]},
                       {"label": "TokenResponse", "generic": "Response", "path": "/login/oauth/access_token", "mandatoryParams": ["access_token"]}],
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


def main():
    scratch, jar, model, label, as_port, mode, n, ua, cl, wait = sys.argv[1:11]
    as_port, ua, cl = int(as_port), int(ua), int(cl)
    run = os.path.join(HERE, "runs", f"{label}-{mode}-{n}")
    os.makedirs(run)
    json.dump(config(as_port, ua, cl), open(os.path.join(run, "config.json"), "w"), indent=1)
    pw_file = os.path.join(scratch, "gitea", ("aff" if label == "affected" else "fix") + ".pw")
    pw = open(pw_file).read().strip()
    body = json.dumps({"name": "msc-backlog-app-" + os.urandom(4).hex(), "redirect_uris": [REDIRECT], "confidential_client": True}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{as_port}/api/v1/user/applications/oauth2", data=body, method="POST",
                                 headers={"Content-Type": "application/json", "Authorization": "Basic " + base64.b64encode(f"{USER}:{pw}".encode()).decode()})
    app = json.load(urllib.request.urlopen(req, timeout=20))
    sec_file = os.path.join(scratch, "gitea", f"secret-{label}-{mode}-{n}")
    open(sec_file, "w").write(app["client_secret"]); os.chmod(sec_file, 0o600)
    log = open(os.path.join(scratch, "gitea", f"proxy-{label}-{mode}-{n}.log"), "w")
    proxy = subprocess.Popen(["java", "-Xmx96m", "-cp", jar, "eu.fbk.msclogger.StandaloneProxy", "config.json"], cwd=run, stdout=log, stderr=subprocess.STDOUT)
    try:
        for _ in range(150):
            if port_open(ua) and port_open(cl):
                break
            time.sleep(0.1)
        else:
            raise SystemExit("proxy did not start")
        drv = subprocess.run(["python3", "-I", os.path.join(HERE, "driver.py"), "--as-port", str(as_port), "--client-id", app["client_id"],
                              "--client-secret-file", sec_file, "--user", USER, "--password-file", pw_file, "--ua-proxy", str(ua),
                              "--client-proxy", str(cl), "--redirect-uri", REDIRECT, "--mode", mode, "--wait", wait],
                             capture_output=True, text=True, timeout=int(wait) + 300)
        open(os.path.join(run, "driver-summary.json"), "w").write(drv.stdout if drv.returncode == 0 else json.dumps({"error": drv.stderr[-400:]}))
        time.sleep(1.0)
    finally:
        proxy.terminate(); proxy.wait(timeout=20); log.close()
    ev = open(os.path.join(run, "events.jsonl")).read()
    assert app["client_secret"] not in ev, "client secret in the event log"
    report = os.path.join(run, "checker-report.json")
    subprocess.run(["java", "-cp", jar, "eu.fbk.msclogger.conformance.Checker", model, "events.jsonl", "--json", "checker-report.json"],
                   cwd=run, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    rep = json.load(open(report))[0]
    print(os.path.basename(run), drv.stdout.strip()[:200], sorted({v["code"] for v in rep.get("violations", [])}), flush=True)


if __name__ == "__main__":
    main()
