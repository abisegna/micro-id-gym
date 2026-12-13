"""Authlib nonce (GHSA-c5mf-xmp2-59rc) and Vikunja (GHSA-xv7q-fvmc-jx96) cases of RESULTS-all.md, on the wrapper of
monitors_eval_all.py (see monitors_eval_airflow.py for the pattern).

authlib-nonce: Authlib 1.8.0 (affected) and 1.9.0 (fixed), Starlette Client unchanged (unseen clients/), with the Keycloak
  hard-coded claim nonce_supported=false of the unseen run (authlib_nonce_eval.mapper). Scenarios: conforming;
  code-injected (the harness's generic one: the attacker's code, bound to the attacker's nonce, is delivered at the
  victim's callback with the victim's state; the advisory's attack, as the unseen run's roadiz case).
vikunja: Vikunja 2.3.0 (affected) and 2.4.0 (fixed), unchanged images, email fallback on (config template with the lane's
  port). Scenarios: conforming (the test user); email-fallback: a local Vikunja account of the victim's email is registered
  (outside the capture, by the API), then the browser logs in at Keycloak as the attacker, whose unverified email claim
  is the victim's (setup_attacker.py of the unseen run). The email-fallback branch is in harness_ext.py.

Usage: MONITORS_SCRATCH=<dir> <python with playwright 1.52> monitors_eval_more.py --tool wpse|bulwark-sw|none [--case NAME ...] [--release R ...] [--scenario S ...]"""
import argparse, json, os, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import monitors_eval_all as X

M, R, PORT, BASE, UNSEEN, ENV = X.M, X.R, X.PORT, X.BASE, X.UNSEEN, X.ENV


def mapper():
    """The IdP's ID Token carries nonce_supported=false (boolean): the copy of authlib_nonce_eval.mapper (that module runs its
    whole evaluation when imported, so it is not imported here)."""
    tok = R.setup_realm.admin()
    _, found = R.setup_realm.call('GET', f'/admin/realms/msc-study/clients?clientId={X.CID_NONCE}', token=tok)
    base = f'/admin/realms/msc-study/clients/{found[0]["id"]}/protocol-mappers/models'
    _, ms = R.setup_realm.call('GET', base, token=tok)
    if not any(m['name'] == 'nonce_supported' for m in ms):
        R.setup_realm.call('POST', base, {'name': 'nonce_supported', 'protocol': 'openid-connect', 'protocolMapper': 'oidc-hardcoded-claim-mapper',
                                          'config': {'claim.name': 'nonce_supported', 'claim.value': 'false', 'jsonType.label': 'boolean',
                                                     'id.token.claim': 'true', 'access.token.claim': 'false', 'userinfo.token.claim': 'false'}}, tok)


X.CID_NONCE = 'msc-unseen-authlib-nonce'


def authlib_nonce(rel, d):
    venv = {'1.8.0': '.venv-authlib-180', '1.9.0': '.venv-authlib-190'}[rel]
    env = dict(os.environ, OIDC_DISCOVERY=R.DISCOVERY, CLIENT_ID='msc-unseen-authlib-nonce', CLIENT_SECRET=ENV['RP_CLIENT_SECRET'],
               REDIRECT_URI=BASE + '/cb', MSC_SHOW_USER='1', NO_PROXY='', no_proxy='')
    return subprocess.Popen([os.path.join(R.ROOT, venv, 'bin', 'python'), '-m', 'uvicorn', 'authlib_starlette_client:app', '--host', '127.0.0.1', '--port', str(PORT)],
                            cwd=os.path.join(R.ROOT, 'clients'), env=env, stdout=open(os.path.join(d, 'client.out'), 'w'), stderr=subprocess.STDOUT)


def vikunja(rel, d):
    t = open(os.path.join(UNSEEN, 'clients', 'vikunja', 'config.yml.tmpl')).read()
    assert t.count('localhost:5090') == 1
    t = t.replace('localhost:5090', f'localhost:{PORT}').replace('__JWT__', os.urandom(16).hex()).replace('__SECRET__', ENV['RP_CLIENT_SECRET'])
    p = os.path.join(d, 'vikunja-config.yml'); open(p, 'w').write(t)
    # Vikunja listens on 3456 inside the namespace; the lane's port is published to it
    c = X.netns_client(f'vikunja/vikunja:{rel}', [], {}, [p + ':/app/vikunja/config.yml:ro'], app_port=3456,
                       extra=['--tmpfs', '/tmp:mode=1777', '--tmpfs', '/db:mode=1777'])   # as the unseen run: SQLite in tmpfs
    import urllib.request
    for _ in range(60):
        try:
            if json.load(urllib.request.urlopen(f'{BASE}/api/v1/info', timeout=3)).get('version'): break
        except Exception: pass
        time.sleep(1)
    return c


X.NEW['authlib-nonce'] = dict(releases=['1.8.0', '1.9.0'], cid='msc-unseen-authlib-nonce', redirect=BASE + '/cb', login=BASE + '/login',
                              cb='/cb', final=BASE + '/app', start=authlib_nonce, scenarios=['conforming', 'code-injected'])
X.NEW['vikunja'] = dict(releases=['2.3.0', '2.4.0'], cid='msc-unseen-vikunja', redirect=BASE + '/auth/openid/keycloak',
                        login=BASE + '/auth/openid/keycloak', cb='/auth/openid/keycloak', final=None, start=vikunja,
                        scenarios=['conforming', 'email-fallback'])
M.CASES.update({k: X.NEW[k] for k in ('authlib-nonce', 'vikunja')})


if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('--tool', required=True, choices=['wpse', 'bulwark-sw', 'none'])
    ap.add_argument('--case', nargs='*'); ap.add_argument('--scenario', nargs='*'); ap.add_argument('--release', nargs='*')
    A = ap.parse_args(); os.makedirs(os.path.join(M.SCRATCH, 'work'), exist_ok=True)
    sys.path.insert(0, os.path.join(UNSEEN, 'clients', 'vikunja')); import setup_attacker
    for name in (A.case or ['authlib-nonce', 'vikunja']):
        c = M.CASES[name]; M.ensure_redirect(c['cid'], c['redirect'])
        if name == 'authlib-nonce': mapper()
        if name == 'vikunja': setup_attacker.setup()
        for rel in (A.release or c['releases']):
            for sc in (A.scenario or c['scenarios']):
                r = M.one(A.tool, name, rel, sc)
                print(json.dumps({k: r.get(k) for k in ('run', 'final_url', 'final_page', 'idp_code_to_token', 'tool_blocking_lines', 'callback_reached_client')}), flush=True)
