"""Writes the two deployment copies of the shipped models used by this case (models/). Only deployment values are
substituted: the registered redirect URI (C1) and, for the extended model, the issuer of the case's Keycloak (C10, C11).
Every other line, and every requirement, is the shipped one. Usage: make_models.py"""
import json, os
HERE = os.path.dirname(os.path.abspath(__file__))
CFG = os.path.abspath(os.path.join(HERE, '..', '..', '..', '..', 'frontend', 'msc-logger-2', 'config'))
ISS = 'http://localhost:11253/realms/msc-rs-statepkce'


def copy(name, out, values):
    m = json.load(open(os.path.join(CFG, name)))
    for c in m['constraints']:
        if c['id'] in values:
            c['values'] = [values[c['id']]]
    m['notes'].append('Deployment copy of ' + name + ' for the statepkce case: values of ' + ', '.join(sorted(values)) + ' substituted, nothing else changed.')
    json.dump(m, open(os.path.join(HERE, 'models', out), 'w'), indent=1)


copy('reference-oidc-code-confidential-nonce-appaccess.json', 'op-nonce-appaccess.json', {'C1': 'http://localhost:11252/oauth2/callback'})
copy('reference-oidc-code-confidential-extended.json', 'native-extended.json', {'C1': 'http://localhost:11254/cb', 'C10': ISS, 'C11': ISS})
print('written')
