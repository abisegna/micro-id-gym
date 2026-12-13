#!/usr/bin/env python3
"""A11 / spring-security-oauth2-jose GHSA-cvc6-q2cp-2xhw (resource server, iss check).

Advisory: when a resource server builds its JwtDecoder with
NimbusJwtDecoder.withIssuerLocation(...).build() and configures no separate issuer
OAuth2TokenValidator, the affected releases (6.5.0..6.5.9) leave issuer validation
off; the fix (6.5.10) restores it. A token whose signature verifies under the trusted
JWKS but whose `iss` is some other value is therefore accepted on the affected release
and rejected on the fixed one. Message constraint: R2 (iss). Discriminator: R6.

Reconstruction (from the advisory text; not a published PoC). The IdP serves OIDC
discovery and JWKS at the configured issuer; conforming token iss = that issuer,
attack token iss = a different value signed by the same key.

Ports: IdP 12250, RS 12252, Logger 12260.
"""
import json, os, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..'))
import h

JAVA17 = subprocess.run(['/usr/libexec/java_home', '-v', '17'],
                        capture_output=True, text=True).stdout.strip() + '/bin/java'
IDP_PORT, IDP_ISSUER = 12250, 'http://127.0.0.1:12250'
RS_PORT, UA = 12252, 12260
SCR = '/private/tmp/claude-501/s/326614501222/scratchpad/runA1112/jvm-build/a11-spring-sec'
JARS = {'affected': os.path.join(SCR, 'rs-6.5.9.jar'), 'fixed': os.path.join(SCR, 'rs-6.5.10.jar')}
VERSION = {'affected': '6.5.9', 'fixed': '6.5.10'}
MODEL = os.path.join(HERE, 'model.json')


def token(scenario):
    now = int(time.time())
    iss = IDP_ISSUER if scenario == 'conforming' else 'http://evil.example:12250'
    return h.mint({'iss': iss, 'sub': 'alice', 'aud': 'rs', 'iat': now, 'exp': now + 3600}, port=IDP_PORT)


def start_rs(rel, logpath):
    h.kill_port(RS_PORT)
    env = dict(os.environ, RS_PORT=str(RS_PORT), IDP_ISSUER=IDP_ISSUER)
    p = subprocess.Popen([JAVA17, '-jar', JARS[rel]], env=env,
                         stdout=open(logpath, 'w'), stderr=subprocess.STDOUT)
    if not h.wait_http('http://127.0.0.1:%d/app' % RS_PORT, ok=(200, 401), tries=180):
        raise RuntimeError('spring RS %s did not come up' % rel)
    return p


def main():
    runsdir = os.path.join(HERE, 'runs')
    os.makedirs(runsdir, exist_ok=True)
    h.write_model(MODEL, to='RS', paths=['/app'], iss=[IDP_ISSUER],
                  keep=('R2', 'R3', 'R4', 'R5'),
                  name='spring-security-oauth2-jose GHSA-cvc6-q2cp-2xhw: resource server iss validation (withIssuerLocation)')
    idp = h.start_idp(os.path.join(runsdir, 'idp.log'), port=IDP_PORT, issuer=IDP_ISSUER)
    try:
        for rel in ('affected', 'fixed'):
            rs = start_rs(rel, os.path.join(runsdir, 'rs-%s.log' % rel))
            try:
                for scen in ('conforming', 'attack'):
                    for n in range(1, 6):
                        out = os.path.join(runsdir, '%s-%s-%d' % (rel, scen, n))
                        os.makedirs(out, exist_ok=True)
                        tok = token(scen)
                        h.logger_config(out, 'ss-%s-%s-%d' % (rel, scen, n), UA, 'RS',
                                        endpoints=[{'actor': 'RS', 'host': '127.0.0.1:%d' % RS_PORT,
                                                    'path': '/app', 'methods': ['GET']}],
                                        labels=[{'label': 'ResourceRequest', 'generic': 'Request', 'path': '/app'},
                                                {'label': 'ResourceResponse', 'generic': 'Response', 'path': '/app'}],
                                        presented={'bearer': True, 'actors': ['RS'], 'jwks': [IDP_ISSUER + '/jwks']})
                        px = h.Proxy(os.path.join(out, 'logger-config.json'), out, UA)
                        st, _ = h.http('GET', 'http://127.0.0.1:%d/app' % RS_PORT,
                                       {'Authorization': 'Bearer ' + tok}, proxy=px.proxy)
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
                rs.terminate(); h.kill_port(RS_PORT); time.sleep(1)
    finally:
        idp.terminate(); h.kill_port(IDP_PORT)
    h.sanitize_tree(runsdir)


if __name__ == '__main__':
    main()
