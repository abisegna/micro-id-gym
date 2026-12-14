#!/usr/bin/env python3
"""Mint an RS256 JWT with openssl (throwaway local key). Reconstruction token (**) for the oathkeeper run.
usage: mint.py <key.pem> <iss> <aud> <sub>  -> prints the compact JWT to stdout"""
import base64, json, subprocess, sys, time

def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def main():
    key, iss, aud, sub = sys.argv[1:5]
    now = int(time.time())
    hdr = {"alg": "RS256", "typ": "JWT", "kid": "throwaway"}
    pl = {"iss": iss, "aud": aud, "sub": sub, "jti": sub + "-" + str(now),
          "iat": now, "nbf": now - 5, "exp": now + 3600}
    signing_input = b64u(json.dumps(hdr, separators=(",", ":")).encode()) + "." + \
                    b64u(json.dumps(pl, separators=(",", ":")).encode())
    p = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key],
                       input=signing_input.encode(), capture_output=True)
    if p.returncode != 0:
        sys.exit("openssl: " + p.stderr.decode())
    sys.stdout.write(signing_input + "." + b64u(p.stdout))

if __name__ == "__main__":
    main()
