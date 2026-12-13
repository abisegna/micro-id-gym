#!/usr/bin/env python3
"""FlyteAdmin CVE-2022-31145 / GHSA-qwrj-9hmp-gpxh (resource server, exp check).

Advisory: go github.com/flyteorg/flyteadmin < 1.1.31; fixed 1.1.31 ("Insufficient AccessToken
Expiration Check"): with an EXTERNAL identity provider, FlyteAdmin as resource server accepted
access tokens after they expired. Releases: affected v1.1.30, fixed v1.1.31 (real images from
cr.flyte.org).

Reconstruction (from the advisory description): the local IdP mints a validly-signed access
token with aud=flyteadmin-api; conforming has exp in the future, attack has exp in the past
(iat 2h ago, exp 1h ago). Marked as a reconstruction (a real IdP cannot issue an expired token).
Presented as Authorization: Bearer to GET /api/v1/projects through the MSC Logger.
"""
import json, os, subprocess, sys, time, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..'))
import h

IMG = {'affected': 'cr.flyte.org/flyteorg/flyteadmin:v1.1.30', 'fixed': 'cr.flyte.org/flyteorg/flyteadmin:v1.1.31'}
AUD = 'flyteadmin-api'
ADMIN_HTTP, ADMIN_GRPC, PG, KUBE, UA = 11603, 11604, 11605, 11606, 11610
NET, PG_C, ADMIN_C = 'tok4-flyte-net', 'tok4-flyte-pg', 'tok4-flyte-admin'
MODEL = os.path.join(HERE, 'model.json')
WRK = None


def sh(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def bring_up(rel):
    sh(['docker', 'rm', '-f', ADMIN_C, PG_C])
    sh(['docker', 'network', 'rm', NET])
    sh(['docker', 'network', 'create', NET])
    cfg = open(os.path.join(HERE, 'flyteadmin_config.tmpl.yaml')).read() \
        .replace('@PG_HOST@', PG_C).replace('@IDP@', h.IDP_ISSUER_HOST).replace('@AUD@', AUD) \
        .replace('httpPort: 8088', 'httpPort: 8088').replace('grpcServerReflection: true',
                                                             'grpcServerReflection: true\n  kube-config: /etc/flyte/cfg/kubeconfig')
    open(os.path.join(WRK, 'flyteadmin_config.yaml'), 'w').write(cfg)
    open(os.path.join(WRK, 'kubeconfig'), 'w').write(
        'apiVersion: v1\nkind: Config\nclusters:\n- {name: dummy, cluster: {server: https://host.docker.internal:%d, insecure-skip-tls-verify: true}}\n'
        'contexts:\n- {name: dummy, context: {cluster: dummy, user: dummy}}\ncurrent-context: dummy\nusers:\n- {name: dummy, user: {token: dummy}}\n' % KUBE)
    sh(['docker', 'run', '-d', '--name', PG_C, '--network', NET, '-e', 'POSTGRES_PASSWORD=postgres',
        '-e', 'POSTGRES_DB=flyteadmin', '-p', '127.0.0.1:%d:5432' % PG, 'postgres:15-alpine'])
    for _ in range(40):
        if sh(['docker', 'exec', PG_C, 'pg_isready', '-U', 'postgres']).returncode == 0:
            break
        time.sleep(0.5)
    sh(['docker', 'run', '--rm', '--network', NET, '--add-host', 'host.docker.internal:host-gateway',
        '-v', WRK + ':/etc/flyte/cfg:ro', '--platform', 'linux/amd64', IMG[rel],
        'flyteadmin', '--config', '/etc/flyte/cfg/flyteadmin_config.yaml', 'migrate', 'run'])
    sh(['docker', 'run', '-d', '--name', ADMIN_C, '--network', NET, '--add-host', 'host.docker.internal:host-gateway',
        '-v', WRK + ':/etc/flyte/cfg:ro', '-v', WRK + ':/etc/secrets:ro',
        '-p', '127.0.0.1:%d:8088' % ADMIN_HTTP, '-p', '127.0.0.1:%d:8089' % ADMIN_GRPC,
        '--platform', 'linux/amd64', IMG[rel],
        'flyteadmin', '--config', '/etc/flyte/cfg/flyteadmin_config.yaml', 'serve'])
    for _ in range(90):
        s, _ = h.http('GET', 'http://127.0.0.1:%d/api/v1/projects' % ADMIN_HTTP)
        if s == 401:
            return True
        time.sleep(1)
    sh(['docker', 'logs', ADMIN_C])
    raise RuntimeError('flyteadmin %s did not come up' % rel)


def token(scen):
    now = int(time.time())
    if scen == 'attack':
        c = {'aud': [AUD], 'sub': 'tester', 'iat': now - 7200, 'exp': now - 3600}
    else:
        c = {'aud': [AUD], 'sub': 'tester', 'iat': now, 'exp': now + 3600}
    return h.mint(c, port=h.IDP_PORT)


def main():
    global WRK
    runsdir = os.path.join(HERE, 'runs')
    os.makedirs(runsdir, exist_ok=True)
    WRK = tempfile.mkdtemp(prefix='tok4-flyte-', dir=h.SCRATCH)
    h.write_model(MODEL, to='RS', paths=['/api/v1/projects'], aud=[AUD], iss=[h.IDP_ISSUER_HOST],
                  keep=('R1', 'R2', 'R3', 'R4', 'R5'), denied_fields=('error', 'code', 'message'),
                  name='FlyteAdmin CVE-2022-31145 (GHSA-qwrj-9hmp-gpxh): resource server access-token expiry')
    # throw-away flyteadmin secrets (generated at run time, outside the repo)
    import base64 as _b64, os as _os
    open(WRK + '/cookie_hash_key', 'w').write(_b64.b64encode(_os.urandom(32)).decode().rstrip('='))
    open(WRK + '/cookie_block_key', 'w').write(_b64.b64encode(_os.urandom(32)).decode().rstrip('='))
    open(WRK + '/claim_symmetric_key', 'w').write(_b64.b64encode(_os.urandom(32)).decode())
    open(WRK + '/oidc_client_secret', 'w').write('dummy-not-used')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-keyout', WRK + '/kube.key',
                    '-out', WRK + '/kube.crt', '-days', '2', '-nodes', '-subj', '/CN=127.0.0.1'],
                   capture_output=True)
    idp = h.start_idp(os.path.join(runsdir, 'idp.log'), port=h.IDP_PORT, issuer=h.IDP_ISSUER_HOST)
    h.kill_port(KUBE)
    kube = subprocess.Popen([h.VENVPY, os.path.join(HERE, 'fake_kube.py'), str(KUBE), WRK + '/kube.crt', WRK + '/kube.key'],
                            stdout=open(os.path.join(runsdir, 'fakekube.log'), 'w'), stderr=subprocess.STDOUT)
    h.port_ready(KUBE)
    try:
        for rel in ('affected', 'fixed'):
            bring_up(rel)
            try:
                for scen in ('conforming', 'attack'):
                    for n in range(1, 6):
                        out = os.path.join(runsdir, '%s-%s-%d' % (rel, scen, n))
                        os.makedirs(out, exist_ok=True)
                        tok = token(scen)
                        h.logger_config(out, 'flyte-%s-%s-%d' % (rel, scen, n), UA, 'RS',
                                        endpoints=[{'actor': 'RS', 'host': 'localhost:%d' % ADMIN_HTTP,
                                                    'path': '/api/v1/projects', 'methods': ['GET']}],
                                        labels=[{'label': 'ResourceRequest', 'generic': 'Request', 'path': '/api/v1/projects'},
                                                {'label': 'ResourceResponse', 'generic': 'Response', 'path': '/api/v1/projects'}],
                                        presented={'bearer': True, 'actors': ['RS'], 'jwks': [h.JWKS_LOCAL]})
                        px = h.Proxy(os.path.join(out, 'logger-config.json'), out, UA)
                        st, _ = h.http('GET', 'http://localhost:%d/api/v1/projects' % ADMIN_HTTP,
                                       {'Authorization': 'Bearer ' + tok}, proxy=px.proxy)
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
                sh(['docker', 'logs', ADMIN_C]).stdout
                sh(['docker', 'rm', '-f', ADMIN_C, PG_C])
    finally:
        kube.terminate(); h.kill_port(KUBE)
        idp.terminate(); h.kill_port(h.IDP_PORT)
        sh(['docker', 'network', 'rm', NET])


if __name__ == '__main__':
    main()
