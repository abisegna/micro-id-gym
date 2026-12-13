"""next-auth (GHSA-x445-f3h2-j279, cross-provider mix-up) case of RESULTS-all.md, on the wrapper of monitors_eval_all.py.

next-auth 4.24.14 (affected) and 4.24.15 (fixed), unchanged (unseen clients/nextauth), two OpenID providers kc-a and kc-b
(two Keycloak clients msc-unseen-nextauth-a / -b of the same realm). The Client's public port is the lane's PORT (NEXTAUTH_URL).
Scenarios: conforming (provider kc-a); mixup (victim's browser starts a sign-in at kc-a and keeps that state; the attacker
signs in at kc-b in another session and the attacker's kc-b callback, with its code, is delivered to the victim's browser
with the victim's kc-a state). The mixup branch is in harness_ext.py. Usage: see monitors_eval_airflow.py."""
import argparse, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import monitors_eval_all as X

M, R, PORT, BASE, UNSEEN, ENV = X.M, X.R, X.PORT, X.BASE, X.UNSEEN, X.ENV
CID_A, CID_B = 'msc-unseen-nextauth-a', 'msc-unseen-nextauth-b'


def nextauth(rel, d):
    env = {'CLIENT_SECRET': ENV['RP_CLIENT_SECRET'], 'NEXTAUTH_SECRET': os.urandom(16).hex(), 'NEXTAUTH_URL': BASE,
           'NEXT_TELEMETRY_DISABLED': '1'}
    return X.netns_client('node:24-bookworm', ['npx', 'next', 'start', '-p', str(PORT)], env,
                          [os.path.join(UNSEEN, 'clients', 'nextauth', rel) + ':/app'], app_port=PORT)


X.NEW['nextauth'] = dict(releases=['4.24.14', '4.24.15'], cid=CID_A, redirect=BASE + '/api/auth/callback/kc-a',
                         login=BASE + '/api/auth/signin/kc-a', cb='/api/auth/callback/kc-a', final=None, start=nextauth,
                         scenarios=['conforming', 'mixup'])
M.CASES['nextauth'] = X.NEW['nextauth']


if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('--tool', required=True, choices=['wpse', 'bulwark-sw', 'none'])
    ap.add_argument('--scenario', nargs='*'); ap.add_argument('--release', nargs='*')
    A = ap.parse_args(); os.makedirs(os.path.join(M.SCRATCH, 'work'), exist_ok=True)
    c = M.CASES['nextauth']; M.ensure_redirect(CID_A, c['redirect']); M.ensure_redirect(CID_B, BASE + '/api/auth/callback/kc-b')
    for rel in (A.release or c['releases']):
        for sc in (A.scenario or c['scenarios']):
            r = M.one(A.tool, 'nextauth', rel, sc)
            print(json.dumps({k: r.get(k) for k in ('run', 'final_url', 'final_page', 'idp_code_to_token', 'tool_blocking_lines', 'callback_reached_client')}), flush=True)
