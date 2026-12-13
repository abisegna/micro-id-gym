#!/usr/bin/env python3
"""Minimal TLS stub of a Kubernetes API server, just enough discovery for FlyteAdmin's
execution-cluster client (controller-runtime client.New) to initialise at boot.

FlyteAdmin's execution cluster is unrelated to the auth/token-validation path under test
(CVE-2022-31145); it only needs to construct a kube client at startup. This stub answers
the discovery endpoints so the REAL flyteadmin binary can boot in a minimal configuration
without a real cluster. It never runs any workflow.

Usage: fake_kube.py <port> <certfile> <keyfile>
"""
import sys, json, ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1]); CERT = sys.argv[2]; KEY = sys.argv[3]

RESP = {
    '/api': {'kind': 'APIVersions', 'versions': ['v1'],
             'serverAddressByClientCIDRs': [{'clientCIDR': '0.0.0.0/0', 'serverAddress': '127.0.0.1'}]},
    '/apis': {'kind': 'APIGroupList', 'apiVersion': 'v1', 'groups': []},
    '/api/v1': {'kind': 'APIResourceList', 'groupVersion': 'v1', 'resources': []},
    '/version': {'major': '1', 'minor': '25', 'gitVersion': 'v1.25.0',
                 'gitCommit': '0', 'gitTreeState': 'clean', 'buildDate': '2022-01-01T00:00:00Z',
                 'goVersion': 'go1.19', 'compiler': 'gc', 'platform': 'linux/amd64'},
}


class H(BaseHTTPRequestHandler):
    def _send(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split('?')[0]
        if path in RESP:
            self._send(RESP[path])
        else:
            # generic empty resource list; keeps discovery happy for unknown groupversions
            self._send({'kind': 'APIResourceList', 'groupVersion': path.strip('/').replace('/apis/', ''),
                        'resources': []})

    do_POST = do_GET
    do_PUT = do_GET
    do_DELETE = do_GET

    def log_message(self, *a):
        pass


if __name__ == '__main__':
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    srv = ThreadingHTTPServer(('0.0.0.0', PORT), H)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print(f'fake-kube up on {PORT}', flush=True)
    srv.serve_forever()
