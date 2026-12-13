#!/usr/bin/env python3
"""A12 / authlib GHSA-fch4-3c6x-j4gc (CVE-2026-114618): JWT-bearer grant accepts
an assertion for the wrong audience.

Advisory: authlib's default RFC 7523 JWT-bearer grant leaves get_audiences() empty,
so verify_claims only checks that an `aud` claim exists, not that it matches this AS.
Affected authlib < 1.9.0; fixed 1.9.0 (rejects when no audiences are configured).

Presentation: the assertion is a form parameter `assertion` in POST /token to the AS;
the AS consumes it. Message constraint R1 (aud). Discriminator R6.

Reconstruction (from the advisory text, NOT a published PoC): the AS does not implement
get_audiences() (the documented-vulnerable default). The assertion is signed by the
local IdP key that the AS trusts; conforming aud = the AS token endpoint, attack aud =
a different value. On the fixed release the default config rejects every assertion
(including conforming) with invalid_grant - a declared breaking change; this produces
no checker violation on a conforming token and is reported on the conforming side.

Ports: IdP 12250, AS 12251, Logger 12261.
"""
import json, os, subprocess, sys, time, urllib.parse
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..'))
import h

SCR = '/private/tmp/claude-501/s/326614501222/scratchpad/runA1112'
IDP_PORT, IDP_ISS = 12250, 'http://127.0.0.1:12250'
AS_PORT, UA = 12251, 12261
AS_ID = 'http://127.0.0.1:%d/token' % AS_PORT
PY = {'affected': SCR + '/al-1.8.0/bin/python', 'fixed': SCR + '/al-1.9.0/bin/python'}
VERSION = {'affected': '1.8.0', 'fixed': '1.9.0'}
MODEL = os.path.join(HERE, 'model.json')


def start_as(rel, logpath):
    h.kill_port(AS_PORT)
    env = dict(os.environ, AS_PORT=str(AS_PORT), IDP_JWKS=IDP_ISS + '/jwks',
               IDP_ISS=IDP_ISS, AS_ID=AS_ID)
    p = subprocess.Popen([PY[rel], os.path.join(HERE, 'as_app.py')], env=env,
                         stdout=open(logpath, 'w'), stderr=subprocess.STDOUT)
    h.port_ready(AS_PORT, tries=80)
    time.sleep(1.5)
    return p


def mint(scenario):
    now = int(time.time())
    aud = AS_ID if scenario == 'conforming' else 'http://other.example/token'
    return h.mint({'iss': IDP_ISS, 'sub': 'alice', 'aud': aud, 'iat': now, 'exp': now + 3600}, port=IDP_PORT)


def main():
    runsdir = os.path.join(HERE, 'runs')
    os.makedirs(runsdir, exist_ok=True)
    h.write_model(MODEL, to='AS', paths=['/token'], aud=[AS_ID], keep=('R1',),
                  served_status='2\\d\\d', denied_fields=('error', 'error_description'),
                  name='authlib GHSA-fch4-3c6x-j4gc: JWT-bearer grant audience validation')
    idp = h.start_idp(os.path.join(runsdir, 'idp.log'), port=IDP_PORT, issuer=IDP_ISS)
    try:
        for rel in ('affected', 'fixed'):
            asp = start_as(rel, os.path.join(runsdir, 'as-%s.log' % rel))
            try:
                for scen in ('conforming', 'attack'):
                    for n in range(1, 6):
                        out = os.path.join(runsdir, '%s-%s-%d' % (rel, scen, n))
                        os.makedirs(out, exist_ok=True)
                        tok = mint(scen)
                        h.logger_config(out, 'al-%s-%s-%d' % (rel, scen, n), UA, 'AS',
                                        endpoints=[{'actor': 'AS', 'host': '127.0.0.1:%d' % AS_PORT,
                                                    'path': '/token', 'methods': ['POST']}],
                                        labels=[{'label': 'TokenRequest', 'generic': 'Request', 'path': '/token'},
                                                {'label': 'TokenResponse', 'generic': 'Response', 'path': '/token'}],
                                        presented={'bearer': False, 'params': ['assertion'],
                                                   'actors': ['AS'], 'jwks': [IDP_ISS + '/jwks']})
                        px = h.Proxy(os.path.join(out, 'logger-config.json'), out, UA)
                        body = urllib.parse.urlencode({'grant_type': 'urn:ietf:params:oauth:grant-type:jwt-bearer',
                                                       'assertion': tok})
                        st, _ = h.http('POST', 'http://127.0.0.1:%d/token' % AS_PORT,
                                       {'Content-Type': 'application/x-www-form-urlencoded'},
                                       body=body, proxy=px.proxy)
                        px.stop()
                        h.scrub(out, [tok])
                        h.run_checker(out, MODEL)
                        vs, codes = h.verdict(out, 'R6')
                        json.dump({'release': rel, 'version': VERSION[rel], 'scenario': scen, 'run': n,
                                   'http_status': st, 'token_claims': h.claims_of(tok), 'R6': vs,
                                   'violations': codes, 'jar_sha256': h.jar_sha()},
                                  open(os.path.join(out, 'result.json'), 'w'), indent=1)
                        print(rel, scen, n, '-> HTTP', st, '| R6', vs, '|', codes)
            finally:
                asp.terminate(); h.kill_port(AS_PORT); time.sleep(1)
    finally:
        idp.terminate(); h.kill_port(IDP_PORT)
    h.sanitize_tree(runsdir)


if __name__ == '__main__':
    main()
