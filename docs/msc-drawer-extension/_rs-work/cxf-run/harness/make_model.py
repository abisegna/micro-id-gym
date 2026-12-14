"""Deployment values of the SHIPPED SAML SSO model (frontend/msc-logger-2/config/reference-saml-sso.json) for the
realm msc-rs-runa78 and one SP: the issuer map (S20), the trusted signer fingerprint (S22), the AssertionConsumerServiceURL
(S1). No constraint is added, removed or changed in type or logic.
Usage: make_model.py <acs-url> <cert.der> <out.json>"""
import base64, hashlib, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SHIPPED = os.path.abspath(os.path.join(HERE, *['..'] * 5, 'frontend', 'msc-logger-2', 'config', 'reference-saml-sso.json'))
REALM_OLD, REALM_NEW = 'msc-study', 'msc-rs-runa78'
acs, cert, out = sys.argv[1], sys.argv[2], sys.argv[3]
fp = hashlib.sha256(open(cert, 'rb').read()).hexdigest()
m = json.load(open(SHIPPED))
text = json.dumps(m).replace(f'/realms/{REALM_OLD}', f'/realms/{REALM_NEW}')
m = json.loads(text)
for c in m['constraints']:
    if c['id'] == 'S20':
        c['map'] = {f'http://localhost:13980/realms/{REALM_NEW}/protocol/saml': f'http://localhost:13980/realms/{REALM_NEW}'}
    if c['id'] == 'S1':
        c['values'] = [acs]
m['trustedSigners'] = {f'http://localhost:13980/realms/{REALM_NEW}': [fp]}
json.dump(m, open(out, 'w'), indent=1)
print('model', out, 'signer', fp[:16], 'acs', acs)
