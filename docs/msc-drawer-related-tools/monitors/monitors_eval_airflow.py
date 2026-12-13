"""Airflow Keycloak provider (GHSA-5w6h-pjw6-wvc6) case of RESULTS-all.md, on the wrapper of monitors_eval_all.py.

Airflow 3.1.3 with apache-airflow-providers-keycloak 0.6.0 (affected) and 0.7.0 (fixed), images built from the unchanged
clients/airflow/Dockerfile (msc-mon-airflow:<release>; the unseen runs' images were not on this machine). The api-server
listens on the lane's port inside the namespace shared with the socat forwarder (localhost:8080 -> host Keycloak), and its
base URL is the lane's address, as in the other cases. Scenarios: conforming; login-csrf (the harness's generic one: the
attacker logs in in another session and the victim's browser opens the attacker's callback; the advisory's attack).

Usage: MONITORS_SCRATCH=<dir> <python with playwright 1.52> monitors_eval_airflow.py --tool wpse|bulwark-sw|none [--release R ...] [--scenario S ...]"""
import argparse, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import monitors_eval_all as X

M, R, PORT, BASE, ENV = X.M, X.R, X.PORT, X.BASE, X.ENV


def airflow(rel, d):
    env = {'AIRFLOW__CORE__AUTH_MANAGER': 'airflow.providers.keycloak.auth_manager.keycloak_auth_manager.KeycloakAuthManager',
           'AIRFLOW__KEYCLOAK_AUTH_MANAGER__CLIENT_ID': 'msc-unseen-airflow', 'AIRFLOW__KEYCLOAK_AUTH_MANAGER__CLIENT_SECRET': ENV['RP_CLIENT_SECRET'],
           'AIRFLOW__KEYCLOAK_AUTH_MANAGER__REALM': 'msc-study', 'AIRFLOW__KEYCLOAK_AUTH_MANAGER__SERVER_URL': 'http://localhost:8080/',
           'AIRFLOW__API__BASE_URL': BASE + '/', 'AIRFLOW__API_AUTH__JWT_SECRET': os.urandom(16).hex(), 'AIRFLOW__CORE__LOAD_EXAMPLES': 'False'}
    cmd = ['bash', '-c', f'airflow db migrate >/dev/null 2>&1 && exec airflow api-server --host 0.0.0.0 --port {PORT}']
    return X.netns_client(f'msc-mon-airflow:{rel}', cmd, env, [], app_port=PORT)


X.NEW['airflow-keycloak'] = dict(releases=['0.6.0', '0.7.0'], cid='msc-unseen-airflow', redirect=BASE + '/auth/login_callback',
                                 login=BASE + '/auth/login', cb='/auth/login_callback', final=None, start=airflow,
                                 scenarios=['conforming', 'login-csrf'])
M.CASES['airflow-keycloak'] = X.NEW['airflow-keycloak']


if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('--tool', required=True, choices=['wpse', 'bulwark-sw', 'none'])
    ap.add_argument('--scenario', nargs='*'); ap.add_argument('--release', nargs='*')
    A = ap.parse_args(); os.makedirs(os.path.join(M.SCRATCH, 'work'), exist_ok=True)
    c = M.CASES['airflow-keycloak']; M.ensure_redirect(c['cid'], c['redirect'])
    for rel in (A.release or c['releases']):
        for sc in (A.scenario or c['scenarios']):
            r = M.one(A.tool, 'airflow-keycloak', rel, sc)
            print(json.dumps({k: r.get(k) for k in ('run', 'final_url', 'final_page', 'idp_code_to_token', 'tool_blocking_lines', 'callback_reached_client')}), flush=True)
