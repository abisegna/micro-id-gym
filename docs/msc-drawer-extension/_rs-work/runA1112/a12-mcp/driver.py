#!/usr/bin/env python3
"""A12 / @modelcontextprotocol/server GHSA-rvq5-wwqv-78pq (MCP TypeScript SDK): server
bearer auth accepted a token issued for another service (no audience check).

Advisory packages/fixes: @modelcontextprotocol/server 2.0.0..<2.3.0 fixed 2.3.0 (also sdk
<1.32.0, express <2.0.2). The @modelcontextprotocol/express wrapper just delegates to the
server package, whose requireBearerAuth is the check location; npm resolves express 2.0.1's
server dep to a fixed 2.3.x, so the server package is pinned directly:
affected 2.2.0, fixed 2.3.0. Confirmed by source: `expectedResource`/`sameResource` absent
in 2.2.0, present in 2.3.0.

Check: the app passes expectedResource (its RFC 8707 resource id) to requireBearerAuth. On
the affected release that option is ignored (no audience check) so a token minted for another
resource is accepted; the fix enforces it. Message constraint R1 (aud). Discriminator R6.

Reconstruction (from the advisory text, NOT a published PoC). Node via nvm (host homebrew node
is broken). Ports: IdP 12250, RS 12253, Logger 12262.
"""
import json, os, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..'))
import h

NODE = os.environ.get('NODE', os.path.expanduser('~/.nvm/versions/node/v22.20.0/bin/node'))
SCR = '/private/tmp/claude-501/s/326614501222/scratchpad/runA1112'
IDP_PORT, IDP_ISS = 12250, 'http://127.0.0.1:12250'
RS_PORT, UA = 12253, 12262
RS_RESOURCE = 'http://127.0.0.1:%d/mcp' % RS_PORT
NODE_MODULES = {'affected': SCR + '/mcp-aff/node_modules', 'fixed': SCR + '/mcp-fix/node_modules'}
VERSION = {'affected': 'express 2.0.1 / server 2.2.0', 'fixed': 'express 2.0.2 / server 2.3.0'}
MODEL = os.path.join(HERE, 'model.json')


def start_rs(rel, logpath):
    h.kill_port(RS_PORT)
    env = dict(os.environ, RS_PORT=str(RS_PORT), IDP_JWKS=IDP_ISS + '/jwks',
               RS_RESOURCE=RS_RESOURCE, NODE_PATH=NODE_MODULES[rel])
    p = subprocess.Popen([NODE, os.path.join(HERE, 'mcp_rs.cjs')], env=env,
                         stdout=open(logpath, 'w'), stderr=subprocess.STDOUT)
    if not h.wait_http('http://127.0.0.1:%d/mcp' % RS_PORT, ok=(200, 401, 400), tries=120):
        raise RuntimeError('mcp RS %s did not come up' % rel)
    return p


def mint(scenario):
    now = int(time.time())
    aud = RS_RESOURCE if scenario == 'conforming' else 'http://other.example/mcp'
    return h.mint({'iss': IDP_ISS, 'sub': 'alice', 'aud': aud, 'iat': now, 'exp': now + 3600}, port=IDP_PORT)


def main():
    runsdir = os.path.join(HERE, 'runs')
    os.makedirs(runsdir, exist_ok=True)
    h.write_model(MODEL, to='RS', paths=['/mcp'], aud=[RS_RESOURCE], keep=('R1',),
                  name='MCP TypeScript SDK GHSA-rvq5-wwqv-78pq: server bearer-auth audience check')
    idp = h.start_idp(os.path.join(runsdir, 'idp.log'), port=IDP_PORT, issuer=IDP_ISS)
    try:
        for rel in ('affected', 'fixed'):
            rs = start_rs(rel, os.path.join(runsdir, 'rs-%s.log' % rel))
            try:
                for scen in ('conforming', 'attack'):
                    for n in range(1, 6):
                        out = os.path.join(runsdir, '%s-%s-%d' % (rel, scen, n))
                        os.makedirs(out, exist_ok=True)
                        tok = mint(scen)
                        h.logger_config(out, 'mcp-%s-%s-%d' % (rel, scen, n), UA, 'RS',
                                        endpoints=[{'actor': 'RS', 'host': '127.0.0.1:%d' % RS_PORT,
                                                    'path': '/mcp', 'methods': ['GET']}],
                                        labels=[{'label': 'ResourceRequest', 'generic': 'Request', 'path': '/mcp'},
                                                {'label': 'ResourceResponse', 'generic': 'Response', 'path': '/mcp'}],
                                        presented={'bearer': True, 'actors': ['RS'], 'jwks': [IDP_ISS + '/jwks']})
                        px = h.Proxy(os.path.join(out, 'logger-config.json'), out, UA)
                        st, _ = h.http('GET', 'http://127.0.0.1:%d/mcp' % RS_PORT,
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
