#!/usr/bin/env python3
"""HashiCorp Vault CVE-2024-5798 / GHSA-32cj-5wx4-gq8p (JWT auth method, aud check).

Advisory (HCSEC-2024-11): go github.com/hashicorp/vault; affected 1.16.0-rc1..<1.16.3 (also
0.11.0..<1.15.9 and 1.17.0-rc1); fixed 1.16.3 (and 1.15.9, 1.17.0). "A bug existed in the JWT
auth method where Vault would only apply the [bound-audience] validation logic if the audience
claim was a single string. ... When Vault encountered an audience claim as a list of strings, it
would skip the validation logic ... and ... the JWT ... may be used to log in." Releases:
affected 1.16.2, fixed 1.16.3.

Reconstruction (from the fix, vault-plugin-auth-jwt PR #295 "invalidate JWT with single
non-empty string aud on empty bound audiences"): a JWT auth role with NO bound_audiences (the
vulnerable precondition). attack token has a single-string aud naming another service
("other-service"): on the affected release (1.16.2) the audience check is skipped and login
succeeds; on the fixed release (1.16.3) the token is rejected ("audience claim found in JWT but
no audiences bound to the role"). conforming token has NO aud claim: a legitimate token for a
role that binds no audience; served on both releases. Marked as a reconstruction. The token is
presented in the JSON body (field "jwt") of POST /v1/auth/jwt/login. R1's accepted-audience
identifier for the party ("vault") is the model's declared value; the attack's foreign aud does
not match it, R1 has no missing:fail so the no-aud conforming token is not evaluable on R1.
"""
import json, os, subprocess, sys, time, secrets
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..'))
import h

IMG = {'affected': 'hashicorp/vault:1.16.2', 'fixed': 'hashicorp/vault:1.16.3'}
PARTY_AUD = 'vault'   # the identifier the party would use for itself (model R1 value)
PORT, UA = 11607, 11610
NAME = 'tok4-vault'
BASE = 'http://localhost:%d' % PORT
MODEL = os.path.join(HERE, 'model.json')


def sh(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def bring_up(rel, root):
    sh(['docker', 'rm', '-f', NAME])
    sh(['docker', 'run', '-d', '--name', NAME, '--add-host', 'host.docker.internal:host-gateway',
        '--cap-add', 'IPC_LOCK', '-p', '127.0.0.1:%d:8200' % PORT,
        '-e', 'VAULT_DEV_ROOT_TOKEN_ID=' + root, '-e', 'VAULT_DEV_LISTEN_ADDRESS=0.0.0.0:8200', IMG[rel]])
    if not h.wait_http(BASE + '/v1/sys/health', ok=(200, 429, 473, 501), tries=120):
        sh(['docker', 'logs', NAME]); raise RuntimeError('vault %s did not come up' % rel)
    hdr = {'X-Vault-Token': root, 'Content-Type': 'application/json'}
    for path, body in [('/v1/sys/auth/jwt', {'type': 'jwt'}),
                       ('/v1/auth/jwt/config', {'jwks_url': h.JWKS_LOCAL.replace('127.0.0.1', 'host.docker.internal'),
                                                'bound_issuer': h.IDP_ISSUER_HOST}),
                       # NO bound_audiences (the vulnerable precondition); bound_subject satisfies
                       # Vault's "at least one bound constraint" rule without binding an audience.
                       ('/v1/auth/jwt/role/demo', {'role_type': 'jwt', 'user_claim': 'sub',
                                                   'bound_audiences': [], 'bound_subject': 'tester',
                                                   'token_policies': ['default']})]:
        s, b = h.http('POST', BASE + path, hdr, json.dumps(body))
        if s not in (200, 204):
            raise RuntimeError('vault setup %s: %s %s' % (path, s, b[:200]))


def token(scen):
    now = int(time.time())
    c = {'sub': 'tester', 'iat': now, 'exp': now + 3600}
    if scen == 'attack':
        c['aud'] = 'other-service'        # single-string foreign aud: the skipped case on the affected release
    return h.mint(c, port=h.IDP_PORT)      # conforming: no aud claim at all


def main():
    runsdir = os.path.join(HERE, 'runs')
    os.makedirs(runsdir, exist_ok=True)
    h.write_model(MODEL, to='RS', paths=['/v1/auth/jwt/login'], aud=[PARTY_AUD], iss=[h.IDP_ISSUER_HOST],
                  keep=('R1', 'R2', 'R3', 'R4', 'R5'), denied_fields=('error', 'errors'), aud_missing='not-evaluable',
                  name='HashiCorp Vault CVE-2024-5798 (GHSA-32cj-5wx4-gq8p): JWT auth role-bound audience')
    idp = h.start_idp(os.path.join(runsdir, 'idp.log'), port=h.IDP_PORT, issuer=h.IDP_ISSUER_HOST)
    try:
        for rel in ('affected', 'fixed'):
            root = secrets.token_urlsafe(16)
            bring_up(rel, root)
            try:
                for scen in ('conforming', 'attack'):
                    for n in range(1, 6):
                        out = os.path.join(runsdir, '%s-%s-%d' % (rel, scen, n))
                        os.makedirs(out, exist_ok=True)
                        tok = token(scen)
                        h.logger_config(out, 'vault-%s-%s-%d' % (rel, scen, n), UA, 'RS',
                                        endpoints=[{'actor': 'RS', 'host': 'localhost:%d' % PORT,
                                                    'path': '/v1/auth/jwt/login', 'methods': ['POST'],
                                                    'contentTypes': ['application/json']}],
                                        labels=[{'label': 'ResourceRequest', 'generic': 'Request', 'path': '/v1/auth/jwt/login'},
                                                {'label': 'ResourceResponse', 'generic': 'Response', 'path': '/v1/auth/jwt/login'}],
                                        presented={'bearer': False, 'json': ['jwt'], 'actors': ['RS'], 'jwks': [h.JWKS_LOCAL]})
                        px = h.Proxy(os.path.join(out, 'logger-config.json'), out, UA)
                        st, b = h.http('POST', BASE + '/v1/auth/jwt/login', {'Content-Type': 'application/json'},
                                       json.dumps({'role': 'demo', 'jwt': tok}), proxy=px.proxy)
                        px.stop()
                        h.scrub(out, [tok, root] + ([json.loads(b)['auth']['client_token']] if st == 200 and b else []))
                        h.run_checker(out, MODEL)
                        vs, codes = h.verdict(out, 'R6')
                        json.dump({'release': rel, 'scenario': scen, 'run': n, 'http_status': st,
                                   'image': IMG[rel], 'token_claims': h.claims_of(tok), 'R6': vs,
                                   'violations': codes, 'jar_sha256': h.jar_sha()},
                                  open(os.path.join(out, 'result.json'), 'w'), indent=1)
                        print(rel, scen, n, '-> HTTP', st, '| R6', vs, '|', codes)
            finally:
                sh(['docker', 'rm', '-f', NAME])
    finally:
        idp.terminate(); h.kill_port(h.IDP_PORT)


if __name__ == '__main__':
    main()
