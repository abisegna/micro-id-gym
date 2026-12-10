"""Unseen CVE 4: Airflow 3.1.3 with apache-airflow-providers-keycloak 0.6.0 (GHSA-5w6h-pjw6-wvc6) and 0.7.0 (fixed),
unchanged images (clients/airflow/Dockerfile). Scenarios: conforming, login-csrf. Prediction (PREDICTIONS.md, item 4):
affected C22, C23 (+ strict field T1.state); fixed C3, C22; requirement C23.
Usage: python3 evaluation/airflow_eval.py [--smoke] [--reuse]"""
import os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import runner as R
RELEASES = {'0.6.0': 'msc-unseen-airflow:0.6.0', '0.7.0': 'msc-unseen-airflow:0.7.0'}
SLUG, CID, PORT = 'airflow-keycloak', 'msc-unseen-airflow', 5050
REDIRECTS = ['http://localhost:5050/auth/login_callback']

class Container:
    def __init__(self, name): self.name = name
    def terminate(self): subprocess.run(['docker', 'rm', '-f', self.name], capture_output=True)

def starter(image):
    def start(d):
        name = 'msc-unseen-airflow-run'
        subprocess.run(['docker', 'rm', '-f', name], capture_output=True)
        env = {'AIRFLOW__CORE__AUTH_MANAGER': 'airflow.providers.keycloak.auth_manager.keycloak_auth_manager.KeycloakAuthManager',
               'AIRFLOW__KEYCLOAK_AUTH_MANAGER__CLIENT_ID': CID, 'AIRFLOW__KEYCLOAK_AUTH_MANAGER__CLIENT_SECRET': R.setup_realm.ENV['RP_CLIENT_SECRET'],
               'AIRFLOW__KEYCLOAK_AUTH_MANAGER__REALM': 'msc-study', 'AIRFLOW__KEYCLOAK_AUTH_MANAGER__SERVER_URL': 'http://localhost:8080/',
               'AIRFLOW__API__BASE_URL': 'http://localhost:5050/', 'AIRFLOW__API_AUTH__JWT_SECRET': os.urandom(16).hex(),
               'AIRFLOW__CORE__LOAD_EXAMPLES': 'False', 'HTTP_PROXY': 'http://host.docker.internal:8082', 'http_proxy': 'http://host.docker.internal:8082',
               'NO_PROXY': '', 'no_proxy': ''}
        args = ['docker', 'run', '-d', '--name', name, '-p', f'{PORT}:8080']
        for k, v in env.items(): args += ['-e', f'{k}={v}']
        subprocess.run(args + [image, 'bash', '-c', 'airflow db migrate >/dev/null 2>&1 && exec airflow api-server --port 8080'], capture_output=True)
        for _ in range(120):
            if R.wait(PORT, tries=1): break
            time.sleep(1)
        time.sleep(3)
        return Container(name)
    return start

R.check_frozen(); R.ensure_client(CID, REDIRECTS)
cfg = lambda n: R.logger_config(n, PORT, '/auth/login', ['/auth/login_callback'])
scen = ['conforming', 'login-csrf']
reps = 1 if '--smoke' in sys.argv else R.REPS
for rel, image in RELEASES.items():
    for sc in scen:
        for k in range(1, reps + 1):
            n = f'{SLUG}-{rel}-{sc}-{k}'
            if '--reuse' in sys.argv and os.path.exists(os.path.join(R.ROOT, R.RUNS, n, 'idp-events.json')): continue
            R.run(n, cfg(n), starter(image), PORT, sc, CID, 'http://localhost:5050/auth/login', '/auth/login_callback')
strict, relaxed = R.models(SLUG, REDIRECTS)
R.summarize(SLUG, list(RELEASES), scen, strict, relaxed, 'C23')
