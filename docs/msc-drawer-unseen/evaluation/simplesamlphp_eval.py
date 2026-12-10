"""Unseen CVE 12: SimpleSAMLphp 2.5.0 (GHSA-q8r6-xj3f-wrrm) and 2.5.2 (fixed), unchanged releases configured as an SP
that trusts two IdPs (clients/simplesamlphp/configure.py; IdP A = realm msc-study, IdP B = realm msc-study-b,
clients/simplesamlphp/setup_idp_b.py). Scenarios: conforming (login at A); swap-idp: the login starts towards A, and
the ACS receives B's IdP-initiated Response (signed assertion without SubjectConfirmationData/InResponseTo) with the
unsigned Response/@InResponseTo set to the ID of the request to A. The SP trusts both IdPs: trustedSigners lists both.
Prediction (PREDICTIONS.md, item 12): affected C20, C21; fixed C20; requirement C21.
Usage: python3 evaluation/simplesamlphp_eval.py [--smoke] [--reuse]"""
import os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'clients', 'simplesamlphp'))
import runner as R
import setup_idp_b
RELEASES = ['2.5.0', '2.5.2']
SLUG, CID, PORT = 'simplesamlphp', 'msc-unseen-ssp', 5080
ACS_PATH = '/module.php/saml/sp/saml2-acs.php/default-sp'; ACS = 'http://localhost:5080' + ACS_PATH
IDP_B_INIT = 'http://localhost:8080/realms/msc-study-b/protocol/saml/clients/ssp'

class Container:
    def __init__(self, name): self.name = name
    def terminate(self): subprocess.run(['docker', 'rm', '-f', self.name], capture_output=True)

def starter(rel):
    def start(d):
        name = 'msc-unseen-ssp-run'
        subprocess.run(['docker', 'rm', '-f', name], capture_output=True)
        subprocess.run(['docker', 'run', '-d', '--name', name, '-p', f'{PORT}:5080', '-v', os.path.join(R.ROOT, 'clients', 'simplesamlphp', rel) + ':/app',
                        '-w', '/app', 'php:8.3-cli', 'php', '-S', '0.0.0.0:5080', '-t', 'public'], capture_output=True)
        time.sleep(1)
        return Container(name)
    return start

R.check_frozen(); R.ensure_saml_client(CID, ACS); setup_idp_b.setup(CID, ACS)
for rel in RELEASES: subprocess.run([sys.executable, os.path.join(R.ROOT, 'clients', 'simplesamlphp', 'configure.py'), os.path.join(R.ROOT, 'clients', 'simplesamlphp', rel)], check=True)
reps = 1 if '--smoke' in sys.argv else R.REPS
SP = ['--sp', 'http://localhost:5080', '--login', '/login.php', '--acs', ACS_PATH, '--app', '/app.php']
for rel in RELEASES:
    for sc, tr in (('conforming', ['none']), ('swap-idp', ['swap-idp', IDP_B_INIT])):
        for k in range(1, reps + 1):
            n = f'{SLUG}-{rel}-{sc}-{k}'
            if '--reuse' in sys.argv and os.path.exists(os.path.join(R.ROOT, R.RUNS, n, 'idp-events.json')): continue
            R.saml_run(n, R.saml_logger_config(n, PORT, '/login.php', ACS_PATH, '/app.php'), starter(rel), PORT, SP, tr, CID)
strict, relaxed = R.saml_models(SLUG, [ACS], trusted_realms=['msc-study', 'msc-study-b'])
R.summarize(SLUG, RELEASES, ['conforming', 'swap-idp'], strict, relaxed, 'C21')
