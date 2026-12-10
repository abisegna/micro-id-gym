"""Unseen CVE 10: GPUStack 2.2.1 (GHSA-62m9-f875-rqw6) and 2.2.2 (fixed), unchanged images, SAML login with Keycloak.
Scenarios: conforming; forge: the attacker's browser, which started no login, posts to the ACS an unsigned Response
naming 'admin'. AppAccess (T4) is the page the callback redirects to after a login ('/'); the outcome is read
from /v2/users/me outside the capture. Prediction (PREDICTIONS.md, item 10): affected C22, C23; fixed C22; C23.
Usage: python3 evaluation/gpustack_eval.py [--smoke] [--reuse]"""
import os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import runner as R
RELEASES = ['2.2.1', '2.2.2']
SLUG, CID, PORT = 'gpustack', 'msc-unseen-gpustack', 5070
ACS = 'http://localhost:5070/auth/saml/callback'

class Container:
    def __init__(self, name): self.name = name
    def terminate(self): subprocess.run(['docker', 'rm', '-f', self.name], capture_output=True)

def starter(rel, pem):
    cert = ''.join(l for l in pem.splitlines() if 'CERTIFICATE' not in l)
    def start(d):
        name = 'msc-unseen-gpustack-run'
        subprocess.run(['docker', 'rm', '-f', name], capture_output=True)
        env = {'GPUSTACK_SAML_IDP_SERVER_URL': R.ISSUER + '/protocol/saml', 'GPUSTACK_SAML_IDP_ENTITY_ID': R.ISSUER,
               'GPUSTACK_SAML_IDP_X509_CERT': cert, 'GPUSTACK_SAML_SP_ENTITY_ID': CID, 'GPUSTACK_SAML_SP_ACS_URL': ACS}
        a = ['docker', 'run', '-d', '--name', name, '-p', f'{PORT}:80']
        for k, v in env.items(): a += ['-e', f'{k}={v}']
        subprocess.run(a + [f'gpustack/gpustack:v{rel}'], capture_output=True)
        for _ in range(90):
            if R.wait(PORT, tries=1): break
            time.sleep(2)
        time.sleep(5)
        return Container(name)
    return start

R.check_frozen(); R.ensure_saml_client(CID, ACS, email_attribute=True); pem = R.idp_cert_pem()
reps = 1 if '--smoke' in sys.argv else R.REPS
SP = ['--sp', 'http://localhost:5070', '--login', '/auth/saml/login', '--acs', '/auth/saml/callback', '--app', '/v2/users/me', '--audience', CID]
for rel in RELEASES:
    for sc, tr in (('conforming', ['none']), ('forge', ['forge', 'admin'])):
        for k in range(1, reps + 1):
            n = f'{SLUG}-{rel}-{sc}-{k}'
            if '--reuse' in sys.argv and os.path.exists(os.path.join(R.ROOT, 'runs', n, 'idp-events.json')): continue
            R.saml_run(n, R.saml_logger_config(n, PORT, '/auth/saml/login', '/auth/saml/callback', '/'), starter(rel, pem), PORT, SP, tr, CID)
strict, relaxed = R.saml_models(SLUG, [ACS])
R.summarize(SLUG, RELEASES, ['conforming', 'forge'], strict, relaxed, 'C23')
