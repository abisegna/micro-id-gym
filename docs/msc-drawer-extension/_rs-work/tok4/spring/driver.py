#!/usr/bin/env python3
"""Spring Security CVE-2018-15801 / GHSA-27xw-p8v6-9jjr (resource server, iss check).

Advisory: spring-security-core and spring-security-oauth2-jose >= 5.1.0, < 5.1.2; fixed 5.1.2.
The resource server's JwtIssuerValidator compared the configured issuer with the token iss via
java.net.URL.equals, which compares hosts by resolved IP: a token with iss http://localhost:PORT
is treated as equal to the configured http://127.0.0.1:PORT (same key signs both). The fix
compares the issuer as a plain String.

Reconstruction (from the advisory description): conforming iss = http://127.0.0.1:PORT, attack iss
= http://localhost:PORT, both signed by the IdP key the RS trusts. Marked as a reconstruction.
"""
import json, os, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..'))
import h

JAVA8 = '/Library/Internet Plug-Ins/JavaAppletPlugin.plugin/Contents/Home/bin/java'
IDP_PORT, IDP_ISSUER = 11601, 'http://127.0.0.1:11601'
RS_PORT, UA = 11602, 11610
JARS = {'affected': '/private/tmp/claude-501/s/326614501222/scratchpad/jvm-build/1-spring-sec-iss/rs-5.1.1.RELEASE.jar',
        'fixed': '/private/tmp/claude-501/s/326614501222/scratchpad/jvm-build/1-spring-sec-iss/rs-5.1.2.RELEASE.jar'}
VERSION = {'affected': '5.1.1.RELEASE', 'fixed': '5.1.2.RELEASE'}
MODEL = os.path.join(HERE, 'model.json')


def token(scenario):
    now = int(time.time())
    iss = IDP_ISSUER if scenario == 'conforming' else 'http://localhost:%d' % IDP_PORT
    return h.mint({'iss': iss, 'sub': 'alice', 'aud': 'rs', 'iat': now, 'exp': now + 3600}, port=IDP_PORT)


def start_rs(version, logpath):
    h.kill_port(RS_PORT)
    env = dict(os.environ, RS_PORT=str(RS_PORT), IDP_ISSUER=IDP_ISSUER)
    p = subprocess.Popen([JAVA8, '-jar', JARS_BY_VER[version]], env=env,
                         stdout=open(logpath, 'w'), stderr=subprocess.STDOUT)
    if not h.wait_http('http://127.0.0.1:%d/app' % RS_PORT, ok=(200, 401), tries=120):
        raise RuntimeError('spring RS %s did not come up' % version)
    return p


JARS_BY_VER = {VERSION[r]: JARS[r] for r in JARS}


def main():
    runsdir = os.path.join(HERE, 'runs')
    os.makedirs(runsdir, exist_ok=True)
    h.write_model(MODEL, to='RS', paths=['/app'], iss=[IDP_ISSUER],
                  keep=('R2', 'R3', 'R4', 'R5'),
                  name='Spring Security CVE-2018-15801 (GHSA-27xw-p8v6-9jjr): resource server iss validation')
    idp = h.start_idp(os.path.join(runsdir, 'idp.log'), port=IDP_PORT, issuer=IDP_ISSUER)
    try:
        for rel in ('affected', 'fixed'):
            rs = start_rs(VERSION[rel], os.path.join(runsdir, 'rs-%s.log' % rel))
            try:
                for scen in ('conforming', 'attack'):
                    for n in range(1, 6):
                        out = os.path.join(runsdir, '%s-%s-%d' % (rel, scen, n))
                        os.makedirs(out, exist_ok=True)
                        tok = token(scen)
                        h.logger_config(out, 'spring-%s-%s-%d' % (rel, scen, n), UA, 'RS',
                                        endpoints=[{'actor': 'RS', 'host': 'localhost:%d' % RS_PORT,
                                                    'path': '/app', 'methods': ['GET']}],
                                        labels=[{'label': 'ResourceRequest', 'generic': 'Request', 'path': '/app'},
                                                {'label': 'ResourceResponse', 'generic': 'Response', 'path': '/app'}],
                                        presented={'bearer': True, 'actors': ['RS'], 'jwks': [IDP_ISSUER + '/jwks']})
                        px = h.Proxy(os.path.join(out, 'logger-config.json'), out, UA)
                        st, _ = h.http('GET', 'http://localhost:%d/app' % RS_PORT,
                                       {'Authorization': 'Bearer ' + tok}, proxy=px.proxy)
                        px.stop()
                        h.scrub(out, [tok])
                        h.run_checker(out, MODEL)
                        vs, codes = h.verdict(out, 'R6')
                        json.dump({'release': rel, 'scenario': scen, 'run': n, 'http_status': st,
                                   'token_claims': h.claims_of(tok), 'R6': vs, 'violations': codes,
                                   'jar_sha256': h.jar_sha()},
                                  open(os.path.join(out, 'result.json'), 'w'), indent=1)
                        print(rel, scen, n, '-> HTTP', st, '| R6', vs, '|', codes)
            finally:
                rs.terminate(); h.kill_port(RS_PORT); time.sleep(1)
    finally:
        idp.terminate(); h.kill_port(IDP_PORT)


if __name__ == '__main__':
    main()
