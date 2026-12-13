#!/usr/bin/env python3
"""Throw-away signer used as a local stand-in for the Auth0 tenant (no Auth0 service is contacted).
  mint.py keygen <keydir> <kid>          RSA key + self-signed certificate; writes jwks-x5c.json (for the SDK, needs x5c)
                                          and jwks.json (n, e only, for the Logger). Run outside the repository.
  mint.py sign <keydir> <kid> <typ> <claims.json>   prints an RS256 JWT (iat / exp are added: now, now + 600 s)
Uses the openssl command line only."""
import base64, json, subprocess, sys, time, os

def b64(b): return base64.urlsafe_b64encode(b).rstrip(b'=').decode()

def keygen(d, kid):
    key, crt = os.path.join(d, 'key.pem'), os.path.join(d, 'cert.pem')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', crt,
                    '-days', '2', '-subj', '/CN=nr6g1-throwaway'], check=True, capture_output=True)
    der = subprocess.run(['openssl', 'x509', '-in', crt, '-outform', 'DER'], check=True, capture_output=True).stdout
    mod = subprocess.run(['openssl', 'rsa', '-in', key, '-noout', '-modulus'], check=True, capture_output=True).stdout
    n = bytes.fromhex(mod.decode().strip().split('=')[1])
    jwk = {'kty': 'RSA', 'use': 'sig', 'alg': 'RS256', 'kid': kid, 'n': b64(n), 'e': 'AQAB'}
    json.dump({'keys': [jwk]}, open(os.path.join(d, 'jwks.json'), 'w'))
    json.dump({'keys': [dict(jwk, x5c=[base64.b64encode(der).decode()])]}, open(os.path.join(d, 'jwks-x5c.json'), 'w'))

def sign(d, kid, typ, claims_file):
    claims = json.load(open(claims_file))
    now = int(time.time())
    claims.setdefault('iat', now); claims.setdefault('exp', now + 600)
    head = {'alg': 'RS256', 'typ': typ, 'kid': kid}
    msg = b64(json.dumps(head, separators=(',', ':')).encode()) + '.' + b64(json.dumps(claims, separators=(',', ':')).encode())
    sig = subprocess.run(['openssl', 'dgst', '-sha256', '-sign', os.path.join(d, 'key.pem')], input=msg.encode(),
                         check=True, capture_output=True).stdout
    print(msg + '.' + b64(sig))

if __name__ == '__main__':
    if sys.argv[1] == 'keygen': keygen(sys.argv[2], sys.argv[3])
    else: sign(*sys.argv[2:6])
