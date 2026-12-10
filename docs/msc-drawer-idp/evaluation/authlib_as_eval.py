"""IdP-side CVEs of Authlib as an authorization server (PREDICTIONS-IDP.md, I8, I9, I15), with servers/authlib_as.py
(Authlib's Flask integration as documented) on the affected and the fixed release:
- I8 CVE-2026-44681 (1.6.11 / 1.6.12): implicit request without openid and an unregistered redirect_uri -> I1;
- I9 CVE-2026-41479 (1.6.9 / 1.6.10): unsupported response_type and an unregistered redirect_uri -> I1;
- I15 CVE-2026-114619 (1.8.0 / 1.9.0): id_token request with openid from a client registered without it -> I5.
Conforming scenario: a logged-in code-flow login of the registered client (restricted client for I15).
Usage: MSC_DEV=1 JAR=<v3 jar> python3 evaluation/authlib_as_eval.py [--smoke] [case ...]"""
import os, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import idp_runner as R

PORT = 5060; AS = f'localhost:{PORT}'; BASE = f'http://{AS}'
REDIRECT = 'http://localhost:5070/cb'; EVIL = 'http://evil.example/cb'
CASES = {
    'authlib-as-44681': {'releases': ['1.6.11', '1.6.12'], 'requirement': 'I1', 'client': 'msc-idp-client',
                         'attack': {'response_type': 'id_token', 'scope': 'profile', 'nonce': 'n1', 'redirect_uri': EVIL}},
    'authlib-as-41479': {'releases': ['1.6.9', '1.6.10'], 'requirement': 'I1', 'client': 'msc-idp-client',
                         'attack': {'response_type': 'foo', 'scope': 'openid', 'redirect_uri': EVIL}},
    'authlib-as-114619': {'releases': ['1.8.0', '1.9.0'], 'requirement': 'I5', 'client': 'msc-idp-restricted', 'login': True,
                          'attack': {'response_type': 'id_token', 'scope': 'openid profile', 'nonce': 'n1', 'redirect_uri': REDIRECT}},
}


def start(rel):
    def f(d):
        R.kill_port(PORT)
        env = dict(os.environ, PORT=str(PORT), ISSUER=BASE, REDIRECT_URIS=REDIRECT)
        return subprocess.Popen([os.path.join(R.ROOT, f'.venv-authlib-as-{rel}', 'bin', 'python'), 'authlib_as.py'],
                                cwd=os.path.join(R.ROOT, 'servers'), env=env, stdout=open(os.path.join(d, 'server.log'), 'w'), stderr=subprocess.STDOUT)
    return f


def scenario(case, sc):
    c = CASES[case]
    def f():
        b = R.browser(); b._own = {AS}
        if sc == 'conforming' or c.get('login'):
            b.get(BASE + '/login', timeout=30)          # outside the model: logs the test user in
        if sc == 'conforming':
            q = {'response_type': 'code', 'client_id': c['client'], 'redirect_uri': REDIRECT, 'state': 's-conf',
                 'scope': 'profile' if c['client'] == 'msc-idp-restricted' else 'openid profile'}
        else:
            q = dict(c['attack'], client_id=c['client'], state='s-att')
        hops = R.follow(b, BASE + '/authorize?' + R.urllib.parse.urlencode(q), {'localhost:5070', 'evil.example'})
        last = hops[-1]
        loc = last[2] or ''
        target = loc.split('?')[0].split('#')[0]
        summ = f'{last[0]}' + (f' -> {target}' if loc else '') + (' with id_token' if 'id_token=' in loc else '') + (' with code' if 'code=' in loc else '') + (' with error' if 'error=' in loc else '')
        return {'hops': hops, 'summary': summ}
    return f


if __name__ == '__main__':
    todo = [a for a in sys.argv[1:] if not a.startswith('--')] or list(CASES)
    reps = 1 if '--smoke' in sys.argv else R.REPS
    for case in todo:
        c = CASES[case]; names = []
        for rel in c['releases']:
            for sc in ('conforming', 'attack'):
                for k in range(1, reps + 1):
                    R.run(f'{case}-{rel}-{sc}-{k}', R.logger_config(case, AS, {'/authorize': ['GET', 'POST'], '/token': ['POST'], '/login': ['GET']},
                          'localhost:5070', {'/cb': ['GET']}, [{'label': 'AuthRequest', 'generic': 'Request', 'path': '/authorize'}]),
                          start(rel), BASE + '/', scenario(case, sc), names)
        regs = {'C1': [REDIRECT], 'I1': [REDIRECT], 'I4': ['profile'] if c['client'] == 'msc-idp-restricted' else ['openid', 'profile']}
        m = R.model(case, 'reference-oidc-idp-authz.json', regs)
        R.summarize(case, c['releases'], ['conforming', 'attack'], m, c['requirement'], 'attack', names)
