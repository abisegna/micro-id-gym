"""Unseen CVE 1: fastapi-users 15.0.1 (GHSA-5j53-63w8-8625) and 15.0.2 (fixed). Scenarios: conforming, login-csrf.
Prediction (PREDICTIONS.md, item 1): affected C3, C7, C22, C23; fixed C3, C22; requirement C7 / C23.
Usage: python3 evaluation/fastapi_users_eval.py [--smoke] [--reuse]"""
import os, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import runner as R
KC = os.path.join(R.DOCS, 'msc-drawer-known-cves')
RELEASES = {'15.0.1': '.venv-fastapiusers-1501', '15.0.2': '.venv-fastapiusers-1502'}
SLUG, CID, PORT = 'fastapi-users', 'msc-unseen-fastapi-users', 5050
REDIRECTS = ['http://localhost:5050/callback']

def starter(venv):
    def start(d):
        env = dict(os.environ, HTTP_PROXY='http://127.0.0.1:8082', http_proxy='http://127.0.0.1:8082', NO_PROXY='', no_proxy='',
                   OIDC_DISCOVERY=R.DISCOVERY, CLIENT_ID=CID, CLIENT_SECRET=R.setup_realm.ENV['RP_CLIENT_SECRET'],
                   REDIRECT_URI=REDIRECTS[0], DB=os.path.join(d, 'users.db'))
        return subprocess.Popen([os.path.join(KC, venv, 'bin', 'python'), '-m', 'uvicorn', 'fastapi_users_client:app', '--host', '127.0.0.1', '--port', str(PORT)],
                                cwd=os.path.join(R.ROOT, 'clients'), env=env, stdout=open(os.path.join(d, 'client.out'), 'w'), stderr=subprocess.STDOUT)
    return start

R.check_frozen(); R.ensure_client(CID, REDIRECTS)
cfg = lambda n: R.logger_config(n, PORT, '/login', ['/callback'])
scen = ['conforming', 'login-csrf']
reps = 1 if '--smoke' in sys.argv else R.REPS
for rel, venv in RELEASES.items():
    for sc in scen:
        for k in range(1, reps + 1):
            n = f'{SLUG}-{rel}-{sc}-{k}'
            if '--reuse' in sys.argv and os.path.exists(os.path.join(R.ROOT, R.RUNS, n, 'idp-events.json')): continue
            R.run(n, cfg(n), starter(venv), PORT, sc, CID, 'http://localhost:5050/login', '/callback')
strict, relaxed = R.models(SLUG, REDIRECTS)
R.summarize(SLUG, list(RELEASES), scen, strict, relaxed, 'C7')
