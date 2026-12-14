#!/usr/bin/env python3
"""Default-mode regression of a candidate msc-logger-2 jar against the shipped jar, on the existing
better-auth captures of _rs-work (runA9 ba-*, backlog/item2-betterauth, race7w).

For every capture (events.jsonl):
  A. Checker: both jars check the stored events.jsonl with the model of that case; the two
     checker reports must be byte-identical (and are also compared with the stored report).
  B. Proxy, default mode (no option): the HTTP exchanges are rebuilt from the stored events
     (method, path, parameters by location, status, Location) and replayed, one after the other,
     through the StandaloneProxy of each jar in front of a stub that returns the rebuilt responses.
     The two event logs must be byte-identical after replacing the values that are random per
     process (event/exchange identifiers, timestamps, per-pipeline redaction tags) with their
     order of first appearance, which keeps every link between events.
The stored events carry redaction tags, not the original secrets, and no raw headers: the replay is
a reconstruction, the same for both jars. Hosts are rewritten to the stub (ports 13980-13982).

usage: regress.py <shipped.jar> <candidate.jar> <workdir>      (workdir: scratch, not committed)
"""
import glob, hashlib, json, os, re, socket, subprocess, sys, threading, time, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
RS = os.path.abspath(os.path.join(HERE, "..", ".."))
STUB, UA, CL = 13980, 13981, 13982
SETS = [("runA9/runs/ba-*", "runA9/model-ba.json"),
        ("backlog/item2-betterauth/runs/*", "backlog/item2-betterauth/model.json"),
        ("race7w/evidence/*", "race7w/scripts/model.json")]


def race7w_config():
    sys.path.insert(0, os.path.join(RS, "race7w", "scripts"))
    import run_full
    return run_full.config()


def rebuild(events, host):
    """[(listener, raw request, raw response)] from the stored events, in the order of the requests."""
    by_ex = {e["inResponseTo"]: e for e in events if e.get("inResponseTo")}
    out = []
    for e in events:
        if not e.get("exchange"):
            continue
        method, target = e["http"].split(" ", 1)
        q, form, js, hdr = [], [], {}, []
        for k, v in e["metadata"].items():
            loc = v["location"]
            if loc == "query": q.append((k, v["value"]))
            elif loc == "body": form.append((k, v["value"]))
            elif loc == "json body": js[k] = v["value"]
            elif loc == "header": hdr.append((k, v["value"]))
        if q:
            target += "?" + urllib.parse.urlencode(q)
        body, ct = b"", None
        if form: body, ct = urllib.parse.urlencode(form).encode(), "application/x-www-form-urlencoded"
        elif js: body, ct = json.dumps(js).encode(), "application/json"
        elif method == "POST": ct = "application/json" if "sign-up" in target else "application/x-www-form-urlencoded"
        req = "%s http://%s%s HTTP/1.1\r\nHost: %s\r\n" % (method, host, target, host)
        for k, v in hdr: req += "%s: %s\r\n" % (k, v)
        if ct: req += "Content-Type: %s\r\n" % ct
        req += "Content-Length: %d\r\nConnection: close\r\n\r\n" % len(body)
        r = by_ex.get(e["exchange"])
        res = b""
        if r is not None:
            status = r["http"].split(" ")[0]
            rq, rjs, rh = [], {}, []
            for k, v in r["metadata"].items():
                loc = v["location"]
                if loc == "location query": rq.append((k, v["value"]))
                elif loc == "json body": rjs[k] = v["value"]
                elif loc == "header" and k.lower() != "location": rh.append((k, v["value"]))
            rbody = json.dumps(rjs).encode() if rjs else b""
            head = "HTTP/1.1 %s X\r\n" % status
            if " -> " in r["http"]:
                loc = r["http"].split(" -> ", 1)[1]
                head += "Location: %s\r\n" % (loc + ("?" + urllib.parse.urlencode(rq) if rq else ""))
            for k, v in rh: head += "%s: %s\r\n" % (k, v)
            if rjs: head += "Content-Type: application/json\r\n"
            head += "Content-Length: %d\r\nConnection: close\r\n\r\n" % len(rbody)
            res = head.encode() + rbody
        out.append((UA if e["src"] == "User-Agent" else CL, req.encode() + body, res))
    return out


class Stub:
    def __init__(self):
        self.next = b""
        self.s = socket.socket(); self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.bind(("127.0.0.1", STUB)); self.s.listen(16)
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            c, _ = self.s.accept()
            data = b""
            while b"\r\n\r\n" not in data:
                ch = c.recv(65536)
                if not ch: break
                data += ch
            m = re.search(rb"content-length: *(\d+)", data, re.I)
            need = int(m.group(1)) if m else 0
            got = len(data.split(b"\r\n\r\n", 1)[1]) if b"\r\n\r\n" in data else 0
            while got < need:
                ch = c.recv(65536)
                if not ch: break
                got += len(ch)
            c.sendall(self.next); c.close()


def port_open(p):
    s = socket.socket(); s.settimeout(0.3)
    try:
        s.connect(("127.0.0.1", p)); return True
    except OSError:
        return False
    finally:
        s.close()


def send(port, raw):
    s = socket.create_connection(("127.0.0.1", port), timeout=30)
    s.sendall(raw)
    while s.recv(65536):
        pass
    s.close()


def replay(jar, cfg, exchanges, stub, d):
    os.makedirs(d, exist_ok=True)
    if os.path.exists(os.path.join(d, "events.jsonl")):
        os.remove(os.path.join(d, "events.jsonl"))
    json.dump(cfg, open(os.path.join(d, "config.json"), "w"), indent=1)
    log = open(os.path.join(d, "proxy.log"), "w")
    p = subprocess.Popen(["java", "-cp", jar, "eu.fbk.msclogger.StandaloneProxy", "config.json"], cwd=d, stdout=log, stderr=subprocess.STDOUT)
    try:
        for _ in range(150):
            if port_open(UA) and port_open(CL): break
            time.sleep(0.1)
        else:
            raise SystemExit("proxy did not start")
        for port, req, res in exchanges:
            stub.next = res
            send(port, req)
    finally:
        p.terminate(); p.wait(timeout=20); log.close()
        while port_open(UA) or port_open(CL):
            time.sleep(0.1)
    return open(os.path.join(d, "events.jsonl"), "rb").read() if os.path.exists(os.path.join(d, "events.jsonl")) else b""


def canon(raw):
    """Random-per-process values replaced by their order of first appearance."""
    seen = {}
    def sub(kind, val):
        return "%s#%d" % (kind, seen.setdefault((kind, val), len([k for k in seen if k[0] == kind])))
    out = []
    for line in raw.decode().splitlines():
        line = re.sub(r'"(id|exchange|inResponseTo)":"([0-9a-f-]{36})"', lambda m: '"%s":"%s"' % (m.group(1), sub("uuid", m.group(2))), line)
        line = re.sub(r'"timestamp":\d+', '"timestamp":0', line)
        line = re.sub(r'redacted:[0-9a-f]{16}', lambda m: sub("redacted", m.group(0)), line)
        out.append(line)
    return ("\n".join(out) + "\n").encode()


def check(jar, model, events, out):
    subprocess.run(["java", "-cp", jar, "eu.fbk.msclogger.conformance.Checker", model, "events.jsonl", "--json", out],
                   cwd=os.path.dirname(events), stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    return open(out, "rb").read()


def main():
    shipped, cand, work = [os.path.abspath(a) for a in sys.argv[1:4]]
    sha = lambda f: hashlib.sha256(open(f, "rb").read()).hexdigest()
    stub = Stub()
    rows, diffs = [], 0
    for pattern, model in SETS:
        for run in sorted(glob.glob(os.path.join(RS, pattern))):
            evf = os.path.join(run, "events.jsonl")
            if not os.path.exists(evf):
                continue
            name = os.path.relpath(run, RS)
            w = os.path.join(work, name.replace("/", "__"))
            os.makedirs(w, exist_ok=True)
            # A. checker on the stored events
            ra = check(shipped, os.path.join(RS, model), evf, os.path.join(w, "report-shipped.json"))
            rb = check(cand, os.path.join(RS, model), evf, os.path.join(w, "report-candidate.json"))
            stored = open(os.path.join(run, "checker-report.json"), "rb").read()
            # B. proxy replay, default mode
            cfgf = os.path.join(run, "config.json")
            cfg = json.load(open(cfgf)) if os.path.exists(cfgf) else race7w_config()
            host = "localhost:%d" % STUB
            for e in cfg["endpoints"]: e["host"] = host
            cfg["listeners"] = {str(UA): "User-Agent", str(CL): "Client"}
            cfg["eventLog"] = "events.jsonl"; cfg["webapp"] = ""
            events = [json.loads(l) for l in open(evf)]
            ex = rebuild(events, host)
            ea = canon(replay(shipped, cfg, ex, stub, os.path.join(w, "shipped")))
            eb = canon(replay(cand, cfg, ex, stub, os.path.join(w, "candidate")))
            open(os.path.join(w, "events-shipped.canon.jsonl"), "wb").write(ea)
            open(os.path.join(w, "events-candidate.canon.jsonl"), "wb").write(eb)
            labels = lambda raw: [json.loads(l)["label"] for l in raw.decode().splitlines()]
            row = {"capture": name, "events_stored": len(events), "events_replayed": len(ea.splitlines()),
                   "checker_report_identical": ra == rb, "checker_report_equals_stored": ra == stored,
                   "proxy_events_identical": ea == eb and len(ea) > 0,
                   "replay_labels_equal_stored": labels(ea) == [e["label"] for e in events],
                   "sha256_events_shipped": hashlib.sha256(ea).hexdigest()[:16], "sha256_events_candidate": hashlib.sha256(eb).hexdigest()[:16]}
            if not (row["checker_report_identical"] and row["proxy_events_identical"]):
                diffs += 1
            rows.append(row)
            print(json.dumps(row), flush=True)
    summary = {"mode": "default (no option)", "shipped_jar_sha256": sha(shipped), "candidate_jar_sha256": sha(cand),
               "captures": len(rows), "differences": diffs, "rows": rows}
    json.dump(summary, open(os.path.join(work, "regression.json"), "w"), indent=1)
    print("captures=%d differences=%d" % (len(rows), diffs))
    sys.exit(1 if diffs else 0)


if __name__ == "__main__":
    main()
