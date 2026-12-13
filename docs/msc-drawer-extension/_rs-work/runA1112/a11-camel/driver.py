#!/usr/bin/env python3
"""A11 / Apache Camel camel-keycloak presented-token cases, KeycloakSecurityPolicy on a
platform-http route guarded route. One Camel app (camel-main + platform-http-main +
camel-keycloak), one Keycloak with realms realma (configured) and realmb (foreign).

Cases (both affected 4.18.2 / fixed 4.18.3):
  47  GHSA-mqwc-6qwc-v9gq (CVE-2026-46455): the access-token validity window is not
      verified (IS_ACTIVE missing from the TokenVerifier), so an EXPIRED token is accepted.
      Policy with requiredRoles=user (so the verify path runs). Message constraint R3 (time).
  48  GHSA-qvc3-6q9x-95pj (CVE-2026-53913): with the default empty requiredRoles /
      requiredPermissions the crypto verification never runs (failing open), so a token with
      a foreign/untrusted signature is accepted. Policy with requiredRoles empty. Message
      constraints R2 (iss) and R5 (signature) - a realmb token.

Discriminator for both: R6 (notServedIfViolated). Reconstruction (from the advisory text,
NOT a published PoC); marked as a reconstruction. Verdicts only from raw checker-report.json.

Keycloak: own container msc-rs-runA1112-kc on 12270 (realms realma/realmb, client cli, user
alice, realm role user, accessTokenLifespan 2s). Ports: Camel RS 12271, Logger 12272.
"""
import json, os, subprocess, sys, time, urllib.request, urllib.parse, urllib.error
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..'))
import h

JAVA17 = subprocess.run(['/usr/libexec/java_home', '-v', '17'], capture_output=True, text=True).stdout.strip() + '/bin/java'
SCR = '/private/tmp/claude-501/s/326614501222/scratchpad/runA1112/jvm-build/a11-camel'
KC = 'http://127.0.0.1:12270'
REALMA_ISS = KC + '/realms/realma'
REALMA_JWKS = REALMA_ISS + '/protocol/openid-connect/certs'
REALMB_JWKS = KC + '/realms/realmb/protocol/openid-connect/certs'
RS_PORT, UA = 12271, 12272

CASES = {
    '46': {'roles': 'user', 'keep': ('R2',), 'attack': 'realmb',
           'affected_v': '4.17.0', 'fixed_v': '4.18.0', 'jwks': [REALMA_JWKS, REALMB_JWKS],
           'ghsa': 'GHSA-c3f3-cc42-xr9v (CVE-2026-23552): cross-realm token accepted (iss not validated)'},
    '47': {'roles': 'user', 'keep': ('R2', 'R3', 'R5'), 'attack': 'expired',
           'affected_v': '4.18.2', 'fixed_v': '4.18.3', 'jwks': [REALMA_JWKS],
           'ghsa': 'GHSA-mqwc-6qwc-v9gq (CVE-2026-46455): expired access token accepted'},
    '48': {'roles': '', 'keep': ('R2', 'R5'), 'attack': 'realmb',
           'affected_v': '4.18.2', 'fixed_v': '4.18.3', 'jwks': [REALMA_JWKS],
           'ghsa': 'GHSA-qvc3-6q9x-95pj (CVE-2026-53913): failing-open, unverified token accepted'},
}


def ropc(realm, client='cli'):
    d = urllib.parse.urlencode({'client_id': client, 'username': 'alice', 'password': 'password',
                                'grant_type': 'password'}).encode()
    return json.load(urllib.request.urlopen(KC + '/realms/' + realm + '/protocol/openid-connect/token', d))['access_token']


def token_for(cfg, scenario):
    if scenario == 'conforming':
        return ropc('realma')                       # 60s lifespan -> valid when recorded
    if cfg['attack'] == 'expired':                  # expired realma token (cli-short = 2s) then wait
        t = ropc('realma', client='cli-short'); time.sleep(3.5); return t
    return ropc('realmb')                           # foreign-realm token (wrong iss)


def start_rs(jar, roles, logpath):
    h.kill_port(RS_PORT)
    env = dict(os.environ, RS_PORT=str(RS_PORT), KC_SERVER=KC, KC_REALM='realma', REQUIRED_ROLES=roles)
    p = subprocess.Popen([JAVA17, '-jar', jar], env=env, stdout=open(logpath, 'w'), stderr=subprocess.STDOUT)
    for _ in range(90):
        s, _ = h.http('GET', 'http://127.0.0.1:%d/api' % RS_PORT, timeout=3)
        if isinstance(s, int):
            return p
        time.sleep(1)
    raise RuntimeError('camel RS %s did not come up' % rel)


def run_case(case):
    cfg = CASES[case]
    runsdir = os.path.join(HERE, 'runs-%s' % case)
    os.makedirs(runsdir, exist_ok=True)
    model = os.path.join(runsdir, 'model.json')
    h.write_model(model, to='RS', paths=['/api'], iss=[REALMA_ISS], keep=cfg['keep'],
                  served_status='2\\d\\d', denied_fields=('error', 'errors'),
                  name='camel-keycloak ' + cfg['ghsa'])
    version = {'affected': cfg['affected_v'], 'fixed': cfg['fixed_v']}
    for rel in ('affected', 'fixed'):
        jar = SCR + '/camel-rs-%s.jar' % version[rel]
        rs = start_rs(jar, cfg['roles'], os.path.join(runsdir, 'rs-%s.log' % rel))
        try:
            for scen in ('conforming', 'attack'):
                for n in range(1, 6):
                    out = os.path.join(runsdir, '%s-%s-%d' % (rel, scen, n))
                    os.makedirs(out, exist_ok=True)
                    tok = token_for(cfg, scen)
                    h.logger_config(out, 'cam%s-%s-%s-%d' % (case, rel, scen, n), UA, 'RS',
                                    endpoints=[{'actor': 'RS', 'host': '127.0.0.1:%d' % RS_PORT,
                                                'path': '/api', 'methods': ['GET']}],
                                    labels=[{'label': 'ResourceRequest', 'generic': 'Request', 'path': '/api'},
                                            {'label': 'ResourceResponse', 'generic': 'Response', 'path': '/api'}],
                                    presented={'bearer': True, 'actors': ['RS'], 'jwks': cfg['jwks']})
                    px = h.Proxy(os.path.join(out, 'logger-config.json'), out, UA)
                    st, _ = h.http('GET', 'http://127.0.0.1:%d/api' % RS_PORT,
                                   {'Authorization': 'Bearer ' + tok}, proxy=px.proxy)
                    px.stop()
                    h.scrub(out, [tok])
                    h.run_checker(out, model)
                    vs, codes = h.verdict(out, 'R6')
                    json.dump({'case': case, 'release': rel, 'scenario': scen,
                               'run': n, 'http_status': st, 'token_claims': h.claims_of(tok), 'R6': vs,
                               'violations': codes, 'version': version[rel], 'jar_sha256': h.jar_sha(),
                               'jar_commit': '74edc8e0 (frontend/msc-logger-2/msc-logger-2.jar)'},
                              open(os.path.join(out, 'result.json'), 'w'), indent=1)
                    print(case, rel, scen, n, '-> HTTP', st, '| R6', vs, '|', codes)
        finally:
            rs.terminate(); h.kill_port(RS_PORT); time.sleep(1)
    h.sanitize_tree(runsdir)


def main():
    for case in (sys.argv[1:] or ['47', '48']):
        run_case(case)


if __name__ == '__main__':
    main()
