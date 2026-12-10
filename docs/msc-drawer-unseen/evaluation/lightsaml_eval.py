"""Unseen CVE 11: lightsaml 4.7.0 (GHSA-w553-pwx6-3mg9) and 4.7.1 (fixed), unchanged, in a minimal SP
(clients/lightsaml/index.php). Scenarios: conforming; wrap: the attacker logs in with their own account, and posts to
the ACS the Response with the genuine signed assertion moved into samlp:Extensions and a forged copy for 'admin'.
Prediction (PREDICTIONS.md, item 11): affected C22, C23; fixed C22; requirement C23.
Usage: python3 evaluation/lightsaml_eval.py [--smoke] [--reuse]"""
import os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import runner as R
RELEASES = ['4.7.0', '4.7.1']
SLUG, CID, PORT = 'lightsaml', 'msc-unseen-lightsaml', 5060
ACS = 'http://localhost:5060/acs'

class Container:
    def __init__(self, name): self.name = name
    def terminate(self): subprocess.run(['docker', 'rm', '-f', self.name], capture_output=True)

def starter(rel, pem):
    def start(d):
        name = 'msc-unseen-lightsaml-run'
        subprocess.run(['docker', 'rm', '-f', name], capture_output=True)
        subprocess.run(['docker', 'run', '-d', '--name', name, '-p', f'{PORT}:5060', '-v', os.path.join(R.ROOT, 'clients', 'lightsaml', rel) + ':/app',
                        '-w', '/app', '-e', f'SP_ENTITY={CID}', '-e', f'IDP_CERT_PEM={pem}', 'php:8.3-cli', 'php', '-S', '0.0.0.0:5060', 'index.php'], capture_output=True)
        time.sleep(1)
        return Container(name)
    return start

R.check_frozen(); R.ensure_saml_client(CID, ACS); pem = R.idp_cert_pem()
reps = 1 if '--smoke' in sys.argv else R.REPS
SP = ['--sp', 'http://localhost:5060', '--acs', '/acs', '--app', '/app']
for rel in RELEASES:
    for sc, tr in (('conforming', ['none']), ('wrap', ['wrap', 'admin'])):
        for k in range(1, reps + 1):
            n = f'{SLUG}-{rel}-{sc}-{k}'
            if '--reuse' in sys.argv and os.path.exists(os.path.join(R.ROOT, R.RUNS, n, 'idp-events.json')): continue
            R.saml_run(n, R.saml_logger_config(n, PORT, '/login', '/acs', '/app'), starter(rel, pem), PORT, SP, tr, CID)
strict, relaxed = R.saml_models(SLUG, [ACS])
R.summarize(SLUG, RELEASES, ['conforming', 'wrap'], strict, relaxed, 'C23')
