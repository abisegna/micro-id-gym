"""IdP-side CVEs of Admidio as a SAML IdP (PREDICTIONS-IDP.md, I6, I7), with the official Docker images of the affected
release v5.0.8 and the fixed release v5.0.9 (servers/admidio_setup.py: same installation and SSO configuration on both)
and a scripted SP (clients/admidio_sp.py) whose AuthnRequests the browser carries with the HTTP-Redirect binding:
- I6 CVE-2026-41669: SP registered with "require signed AuthnRequests"; attack = unsigned AuthnRequest -> I11;
- I7 CVE-2026-41670: SP registered without that option; attack = AuthnRequest with the SP's entity ID and an
  attacker ACS URL (unsigned, as an attacker cannot sign) -> I1.
Conforming scenario: signed AuthnRequest with the registered ACS URL. The browser logs in to Admidio first (outside
the model), then sends the AuthnRequest; the IdP answers with the auto-submit HTML form of the HTTP-POST binding,
whose SAMLResponse the Logger decodes.
Deployment parameters (not changes to the model):
- Logger: actors IdP (Admidio) and SP; label AuthnRequest = request to the SSO endpoint with SAMLRequest; metadata
  adds the HTTP-Redirect query parameters Signature and SigAlg, so T1.Signature (I10) is the redirect-binding
  signature. (With the HTTP-POST binding the signature is the XML ds:Signature, reported as ResponseSignature =
  present on the root element; I10 would then be set to T1.ResponseSignature. Not used here.)
- I6: label AuthResponse = a SAMLResponse that carries an Assertion. Admidio answers a rejected request with an error
  Response (StatusCode Responder, no Assertion), as SAML Core 3.2.2.2 prescribes; that is not the authentication
  response that I11 forbids, so it keeps the auxiliary label Response.
- I7: label AuthResponse = any SAMLResponse (M10 covers error responses too); the SP does not set
  AuthnRequestsSigned, so I10/I11 do not apply to this deployment and are removed from its model copy.
Usage: MSC_DEV=1 JAR=<v3 jar> UA_PORT=8097 CLIENT_PORT=8098 python3 evaluation/admidio_eval.py [--smoke] [--keep] [case ...]"""
import json, os, re, subprocess, sys, base64, html, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import idp_runner as R
sys.path.insert(0, os.path.join(R.ROOT, 'servers')); sys.path.insert(0, os.path.join(R.ROOT, 'clients'))
import admidio_setup as S
import admidio_sp as SP

SSO = '/modules/sso/index.php/saml/sso'
ACS = S.ACS; EVIL = 'http://evil.example/acs'
CASES = {
    'admidio-41669': {'releases': ['5.0.8', '5.0.9'], 'requirement': 'I11', 'sp': f'http://{S.SP_HOST}/sp-signed',
                      'attack': {'acs': ACS, 'sign': False}, 'assertionOnly': True},
    'admidio-41670': {'releases': ['5.0.8', '5.0.9'], 'requirement': 'I1', 'sp': f'http://{S.SP_HOST}/sp',
                      'attack': {'acs': EVIL, 'sign': False}, 'assertionOnly': False},
}
METADATA = ['SAMLRequest', 'SAMLResponse', 'RelayState', 'SigAlg', 'Signature', 'SAMLMessage', 'ID', 'InResponseTo', 'Destination',
            'AssertionConsumerServiceURL', 'ProtocolBinding', 'Issuer', 'StatusCode', 'Assertion', 'Audience', 'Recipient',
            'SubjectInResponseTo', 'ResponseSignature', 'AssertionSignature']


def logger_config(case, rel):
    host = f'localhost:{S.RELEASES[rel]}'
    resp = ['SAMLResponse', 'Assertion'] if CASES[case]['assertionOnly'] else ['SAMLResponse']
    return {'protocol': 'SAML', 'sessionId': 'idp-' + case, 'webapp': '', 'eventLog': '', 'keepAnomalous': True,
            'defaultSource': 'User-Agent', 'listeners': {str(R.UA_PORT): 'User-Agent', str(R.CLIENT_PORT): 'SP'},
            'metadata': METADATA,
            'endpoints': [{'actor': 'IdP', 'host': host, 'path': SSO, 'methods': ['GET', 'POST']},
                          {'actor': 'IdP', 'host': host, 'path': '/system/login.php', 'methods': ['GET', 'POST']},
                          {'actor': 'SP', 'host': S.SP_HOST, 'path': '/acs', 'methods': ['POST']}],
            'labels': [{'label': 'AuthnRequest', 'generic': 'Request', 'path': SSO, 'requiredParams': ['SAMLRequest'], 'mandatoryParams': ['ID', 'Issuer']},
                       {'label': 'AuthResponse', 'generic': 'Response', 'path': SSO, 'requiredParams': resp},
                       {'label': 'AuthResponse', 'generic': 'Error', 'path': SSO, 'requiredParams': resp}]}


class Logs:
    """Stand-in for the server process of idp_runner.run: the containers run for the whole evaluation; on terminate
    the log lines of this run are saved to server.log."""
    def __init__(self, rel, d): self.rel, self.d, self.t = rel, d, time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(time.time() - 1))
    def terminate(self):
        out = subprocess.run(['docker', 'logs', '--since', self.t + 'Z', S.name(self.rel)], capture_output=True, text=True)
        open(os.path.join(self.d, 'server.log'), 'w').write(out.stdout + out.stderr)


def scenario(case, rel, sc):
    c = CASES[case]; base = f'http://localhost:{S.RELEASES[rel]}'; pw = S.env()['ADMPW']
    def f():
        b = R.browser()
        r = b.get(base + '/system/login.php', timeout=30)                  # outside the model: logs the test user in
        tok = re.search(r'name="adm_csrf_token"[^>]*value="([^"]+)"', r.text).group(1)
        r = b.post(base + '/system/login.php?mode=check', data={'adm_csrf_token': tok, 'usr_login_name': 'admin', 'usr_password': pw}, timeout=30)
        login = r.json().get('status') if 'json' in r.headers.get('Content-Type', '') else r.status_code
        a = {'acs': ACS, 'sign': True} if sc == 'conforming' else c['attack']
        r = b.get(SP.redirect_url(base + SSO, c['sp'], a['acs'], sign=a['sign']), allow_redirects=False, timeout=60)
        m = re.search(r'name="SAMLResponse" value="([^"]+)"', r.text); act = re.search(r'<form[^>]*action="([^"]+)"', r.text)
        x = base64.b64decode(html.unescape(m.group(1))).decode() if m else ''
        st = re.search(r'<samlp?:StatusCode Value="[^"]*:([A-Za-z]+)"', x)
        summ = f'{r.status_code}' + (f' form -> {html.unescape(act.group(1))} {st.group(1) if st else "?"}' if m else ' no SAMLResponse') \
               + (' with Assertion' if re.search(r'<(saml:)?Assertion[ >]', x) else '')
        return {'login': login, 'request': a, 'status': r.status_code, 'summary': summ}
    return f


def model(case):
    c = CASES[case]
    m = json.load(open(os.path.join(R.TOOL, 'config', 'reference-saml-idp.json')))
    for k in m['constraints']:
        if k['id'] in ('C1', 'I1'): k['values'] = [ACS]
    if case == 'admidio-41670':
        m['constraints'] = [k for k in m['constraints'] if k['id'] not in ('I10', 'I11')]
        m['description'] += ' Deployment: SP registered without AuthnRequestsSigned, so I10/I11 do not apply.'
    p = os.path.join(R.MODELS, case + '.json'); json.dump(m, open(p, 'w'), indent=1)
    return p


if __name__ == '__main__':
    todo = [a for a in sys.argv[1:] if not a.startswith('--')] or list(CASES)
    reps = 1 if '--smoke' in sys.argv else R.REPS
    S.up()
    try:
        for case in todo:
            c = CASES[case]; names = []
            for rel in c['releases']:
                for sc in ('conforming', 'attack'):
                    for k in range(1, reps + 1):
                        R.run(f'{case}-{rel}-{sc}-{k}', logger_config(case, rel), lambda d, rel=rel: Logs(rel, d),
                              f'http://localhost:{S.RELEASES[rel]}/system/login.php', scenario(case, rel, sc), names)
            R.summarize(case, c['releases'], ['conforming', 'attack'], model(case), c['requirement'], 'attack', names)
    finally:
        if '--keep' not in sys.argv: S.down()
