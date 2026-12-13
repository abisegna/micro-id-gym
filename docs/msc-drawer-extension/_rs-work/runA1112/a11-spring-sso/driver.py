#!/usr/bin/env python3
"""A11 / spring-cloud-sso-connector GHSA-q4q2-93pw-qwgf (CVE-2018-1256): issuer-validation
regression in the Spring Cloud SSO Connector resource server.

Advisory: connector 2.1.2.RELEASE disables issuer validation in resource servers not bound to
the SSO service; a token from another service plan (different issuer) is accepted. Fixed 2.1.3.
When the SSO service is not bound via VCAP and sso.connector.cloud.available is unset, 2.1.2 does
not wire the IssuerClaimVerifier, so iss is not checked; 2.1.3 does. Message constraint R2 (iss).
Discriminator R6.

Reconstruction (from the advisory text, NOT a published PoC): local PyJWT IdP serves JWKS at the
ssoServiceUrl; conforming token iss = ssoServiceUrl, attack token iss = another value signed by
the same key. Resource server (Spring Boot 1.5.9, @EnableResourceServer, JwkTokenStore keyed on
the IdP JWKS) built in a JDK-8 maven container, run with the host Java 8 JRE.

Ports: IdP 12250, RS 12254, Logger 12263.
"""
import json, os, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..'))
import h

JAVA8 = '/Library/Internet Plug-Ins/JavaAppletPlugin.plugin/Contents/Home/bin/java'
SCR = '/private/tmp/claude-501/s/326614501222/scratchpad/runA1112/jvm-build/a11-spring-sso'
IDP_PORT, IDP_ISSUER = 12250, 'http://127.0.0.1:12250'
RS_PORT, UA = 12254, 12263
JARS = {'affected': SCR + '/rs-2.1.2.RELEASE.jar', 'fixed': SCR + '/rs-2.1.3.RELEASE.jar'}
VERSION = {'affected': '2.1.2.RELEASE', 'fixed': '2.1.3.RELEASE'}
MODEL = os.path.join(HERE, 'model.json')


def token(scenario):
    now = int(time.time())
    iss = IDP_ISSUER if scenario == 'conforming' else 'http://other-plan.example:12250'
    return h.mint({'iss': iss, 'sub': 'alice', 'user_name': 'alice', 'client_id': 'cli',
                   'aud': 'rs', 'scope': ['openid'], 'iat': now, 'exp': now + 3600}, port=IDP_PORT)


def start_rs(rel, logpath):
    h.kill_port(RS_PORT)
    env = dict(os.environ, RS_PORT=str(RS_PORT), IDP_ISSUER=IDP_ISSUER, IDP_JWKS=IDP_ISSUER + '/jwks')
    p = subprocess.Popen([JAVA8, '-jar', JARS[rel]], env=env, stdout=open(logpath, 'w'), stderr=subprocess.STDOUT)
    if not h.wait_http('http://127.0.0.1:%d/app' % RS_PORT, ok=(200, 401, 403), tries=180):
        raise RuntimeError('spring-sso RS %s did not come up' % rel)
    return p


def main():
    runsdir = os.path.join(HERE, 'runs')
    os.makedirs(runsdir, exist_ok=True)
    h.write_model(MODEL, to='RS', paths=['/app'], iss=[IDP_ISSUER], keep=('R2', 'R3', 'R5'),
                  name='spring-cloud-sso-connector GHSA-q4q2-93pw-qwgf: resource server iss validation')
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
                        h.logger_config(out, 'sso-%s-%s-%d' % (rel, scen, n), UA, 'RS',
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
                                   'violations': codes, 'jar_sha256': h.jar_sha(),
                                   'jar_commit': '74edc8e0 (frontend/msc-logger-2/msc-logger-2.jar)'},
                                  open(os.path.join(out, 'result.json'), 'w'), indent=1)
                        print(rel, scen, n, '-> HTTP', st, '| R6', vs, '|', codes)
            finally:
                rs.terminate(); h.kill_port(RS_PORT); time.sleep(1)
    finally:
        idp.terminate(); h.kill_port(IDP_PORT)
    h.sanitize_tree(runsdir)


if __name__ == '__main__':
    main()
