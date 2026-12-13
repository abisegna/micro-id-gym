#!/usr/bin/env python3
"""OpenFGA CVE-2026-55689 / GHSA-hcxc-wf8j-23hv (resource server, aud check).

Advisory: go github.com/openfga/openfga <= 1.17.1; fixed 1.18.0. "OpenFGA's OIDC authenticator
skipped JWT audience (aud) validation when no audience was configured. ... a token minted for an
unrelated service could authenticate to OpenFGA." Preconditions: authn.method=oidc, authn.oidc.issuer
set but authn.oidc.audience NOT set. Fix: 1.18.0 refuses to start unless both issuer and audience are
set, and the aud claim is always validated. Releases: affected 1.17.1, fixed 1.18.0.

Reconstruction (from the advisory's own preconditions): the affected release runs with issuer only
(the vulnerable config) and accepts a token whose aud names another service; the fixed release
requires audience to be set, so it runs with issuer+audience (the fix's mandated config) and
rejects the foreign-aud token. The config difference between the two releases IS the fix and is
recorded here. attack token aud="other-service"; conforming token aud="openfga-aud". Marked as a
reconstruction of the advisory's described condition (no public PoC). Presented Authorization:
Bearer to GET /stores through the MSC Logger.
"""
import json, os, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..'))
import h

IMG = {'affected': 'openfga/openfga:v1.17.1', 'fixed': 'openfga/openfga:v1.18.0'}
AUD = 'openfga-aud'
PORT, UA = 11608, 11610
NAME = 'tok4-openfga'
BASE = 'http://localhost:%d' % PORT
MODEL = os.path.join(HERE, 'model.json')


def sh(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def bring_up(rel):
    sh(['docker', 'rm', '-f', NAME])
    env = ['-e', 'OPENFGA_AUTHN_METHOD=oidc', '-e', 'OPENFGA_AUTHN_OIDC_ISSUER=' + h.IDP_ISSUER_HOST]
    if rel == 'fixed':
        env += ['-e', 'OPENFGA_AUTHN_OIDC_AUDIENCE=' + AUD]   # fixed refuses to start without this
    # v1.17.1 runs native arm64; the local v1.18.0 arm64 image is broken (exec format error), so the
    # fixed release is run from the amd64 image under emulation.
    plat = ['--platform', 'linux/amd64'] if rel == 'fixed' else []
    sh(['docker', 'run', '-d', '--name', NAME, '--add-host', 'host.docker.internal:host-gateway',
        *plat, '-p', '127.0.0.1:%d:8080' % PORT, *env, IMG[rel], 'run'])
    if not h.wait_http('http://localhost:%d/healthz' % PORT, ok=(200,), tries=120):
        sh(['docker', 'logs', NAME]); raise RuntimeError('openfga %s did not come up' % rel)


def token(scen):
    now = int(time.time())
    aud = AUD if scen == 'conforming' else 'other-service'
    return h.mint({'aud': aud, 'sub': 'tester', 'iat': now, 'exp': now + 3600}, port=h.IDP_PORT)


def main():
    runsdir = os.path.join(HERE, 'runs')
    os.makedirs(runsdir, exist_ok=True)
    h.write_model(MODEL, to='RS', paths=['/stores'], aud=[AUD], iss=[h.IDP_ISSUER_HOST],
                  keep=('R1', 'R2', 'R3', 'R4', 'R5'),
                  name='OpenFGA CVE-2026-55689 (GHSA-hcxc-wf8j-23hv): resource server audience validation')
    idp = h.start_idp(os.path.join(runsdir, 'idp.log'), port=h.IDP_PORT, issuer=h.IDP_ISSUER_HOST)
    try:
        for rel in ('affected', 'fixed'):
            bring_up(rel)
            try:
                for scen in ('conforming', 'attack'):
                    for n in range(1, 6):
                        out = os.path.join(runsdir, '%s-%s-%d' % (rel, scen, n))
                        os.makedirs(out, exist_ok=True)
                        tok = token(scen)
                        h.logger_config(out, 'openfga-%s-%s-%d' % (rel, scen, n), UA, 'RS',
                                        endpoints=[{'actor': 'RS', 'host': 'localhost:%d' % PORT,
                                                    'path': '/stores', 'methods': ['GET']}],
                                        labels=[{'label': 'ResourceRequest', 'generic': 'Request', 'path': '/stores'},
                                                {'label': 'ResourceResponse', 'generic': 'Response', 'path': '/stores'}],
                                        presented={'bearer': True, 'actors': ['RS'], 'jwks': [h.JWKS_LOCAL]})
                        px = h.Proxy(os.path.join(out, 'logger-config.json'), out, UA)
                        st, _ = h.http('GET', BASE + '/stores', {'Authorization': 'Bearer ' + tok}, proxy=px.proxy)
                        px.stop()
                        h.scrub(out, [tok])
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
