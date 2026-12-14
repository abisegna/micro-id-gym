#!/usr/bin/env python3
"""Mock RFC 7662 introspection servers A and B, and an upstream echo, for the oathkeeper run.
Introspection server A accepts tokens whose jti starts with 'attack' or 'primeA' (active:true).
Introspection server B accepts tokens whose jti starts with 'confB' (active:true); everything else active:false.
The token value is opaque to these servers; they decode the JWT payload only to read jti/exp for the response.
usage: mockservers.py <portA> <portB> <portUpstream>"""
import base64, json, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import urllib.parse

def payload_of(tok):
    try:
        p = tok.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    except Exception:
        return {}

def make_introspect(accept_prefixes):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass
        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(n).decode()
            form = urllib.parse.parse_qs(body)
            tok = form.get("token", [""])[0]
            pl = payload_of(tok)
            jti = pl.get("jti", "")
            active = any(jti.startswith(p) for p in accept_prefixes)
            resp = {"active": active}
            if active:
                resp.update({"sub": pl.get("sub", ""), "iss": pl.get("iss", ""),
                             "aud": pl.get("aud", ""), "exp": pl.get("exp", int(time.time()) + 3600),
                             "token_type": "Bearer", "scope": "openid"})
            out = json.dumps(resp).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)
    return H

class Upstream(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def do_GET(self):
        out = json.dumps({"served": True, "path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

def serve(port, handler):
    ThreadingHTTPServer(("0.0.0.0", port), handler).serve_forever()

def main():
    pa, pb, pu = map(int, sys.argv[1:4])
    for port, h in ((pa, make_introspect(["attack", "primeA"])),
                    (pb, make_introspect(["confB"])),
                    (pu, Upstream)):
        threading.Thread(target=serve, args=(port, h), daemon=True).start()
    while True:
        time.sleep(3600)

if __name__ == "__main__":
    main()
