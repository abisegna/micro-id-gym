#!/usr/bin/env python3
"""Local PyJWT IdP / JWKS issuer and JWT minter for the tok4 presented-token cases.

A throw-away RSA key is generated in memory at start (nothing persisted). The server serves
OIDC discovery, OAuth2 server metadata and a JWKS for the issuer passed on the command line; a
mint endpoint signs JWT access tokens with controlled iss / aud / exp / alg. One IdP serves all
four cases; the issuer base URL is passed per case so the discovery documents are reachable by
the container under test (host.docker.internal) or by a host process (127.0.0.1).

Usage:
  idp.py serve <port> <issuer_base_url>
  (minting is done over HTTP: GET /mint?claims=<urlencoded-json>[&alg=none][&bad_sig=1])
"""
import sys, json, time, base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

KID = 'tok4-key'


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b'=').decode()


def serve(port, issuer):
    issuer = issuer.rstrip('/')
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = key.private_bytes(serialization.Encoding.PEM,
                                 serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    jwk.pop('key_ops', None)  # legacy Spring Security OAuth JwkSetConverter mis-parses array members
    jwk.update({'kid': KID, 'use': 'sig', 'alg': 'RS256'})
    jwks = {'keys': [jwk]}
    meta = {
        'issuer': issuer,
        'authorization_endpoint': issuer + '/authorize',
        'token_endpoint': issuer + '/token',
        'jwks_uri': issuer + '/jwks',
        'userinfo_endpoint': issuer + '/userinfo',
        'response_types_supported': ['code', 'token', 'id_token'],
        'grant_types_supported': ['authorization_code', 'client_credentials', 'refresh_token'],
        'subject_types_supported': ['public'],
        'scopes_supported': ['openid', 'profile', 'all', 'offline'],
        'id_token_signing_alg_values_supported': ['RS256'],
        'token_endpoint_auth_methods_supported': ['client_secret_basic', 'none'],
        'claims_supported': ['sub', 'aud', 'iss', 'exp', 'iat', 'nbf'],
    }

    def mint(claims, alg='RS256', bad_sig=False):
        claims = dict(claims)
        claims.setdefault('iss', issuer)
        now = int(time.time())
        claims.setdefault('iat', now)
        if alg == 'none':
            header = {'alg': 'none', 'typ': 'JWT'}
            return b64u(json.dumps(header).encode()) + '.' + b64u(json.dumps(claims).encode()) + '.'
        tok = jwt.encode(claims, priv_pem, algorithm=alg, headers={'kid': KID})
        if bad_sig:
            h, p, s = tok.split('.')
            raw = base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))
            raw = bytes([raw[0] ^ 0xFF]) + raw[1:]
            tok = h + '.' + p + '.' + b64u(raw)
        return tok

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, obj, code=200):
            body = obj if isinstance(obj, (bytes, bytearray)) else json.dumps(obj).encode()
            self.send_response(code)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            u = urlparse(self.path)
            p = u.path
            if p in ('/.well-known/openid-configuration', '/.well-known/oauth-authorization-server'):
                self._send(meta)
            elif p in ('/jwks', '/jwks.json', '/.well-known/jwks.json'):
                self._send(jwks)
            elif p == '/mint':
                q = parse_qs(u.query)
                claims = json.loads(q.get('claims', ['{}'])[0])
                alg = q.get('alg', ['RS256'])[0]
                bad = q.get('bad_sig', ['0'])[0] == '1'
                tok = mint(claims, alg, bad)
                self._send({'access_token': tok, 'claims': claims})
            else:
                self._send({'error': 'not found', 'path': p}, 404)

    srv = ThreadingHTTPServer(('0.0.0.0', port), H)
    print(f'idp up on {port} issuer={issuer} kid={KID}', flush=True)
    srv.serve_forever()


if __name__ == '__main__':
    serve(int(sys.argv[2]), sys.argv[3])
