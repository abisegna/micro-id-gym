"""Second IdP for the SimpleSAMLphp case: Keycloak realm msc-study-b, with the test user of the .env file and a SAML
client for the SP that signs the assertion (not the Response) and allows IdP-initiated login. Idempotent."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'evaluation'))
import runner as R
S = R.setup_realm
REALM_B = 'msc-study-b'

def setup(cid, acs):
    tok = S.admin()
    st, _ = S.call('GET', f'/admin/realms/{REALM_B}', token=tok)
    if st != 200:
        st, _ = S.call('POST', '/admin/realms', {'realm': REALM_B, 'enabled': True}, tok); assert st == 201, st
    _, users = S.call('GET', f'/admin/realms/{REALM_B}/users?username={S.ENV["TEST_USER"]}&exact=true', token=tok)
    if not users:
        st, _ = S.call('POST', f'/admin/realms/{REALM_B}/users', {'username': S.ENV['TEST_USER'], 'enabled': True, 'email': S.ENV['TEST_USER'] + '@b.test',
                       'emailVerified': True, 'firstName': 'b', 'lastName': 'b',
                       'credentials': [{'type': 'password', 'value': S.ENV['TEST_USER_PASSWORD'], 'temporary': False}]}, tok); assert st == 201, st
    c = {'clientId': cid, 'protocol': 'saml', 'enabled': True, 'redirectUris': [acs], 'frontchannelLogout': False,
         'attributes': {'saml.client.signature': 'false', 'saml.server.signature': 'false', 'saml.assertion.signature': 'true',
                        'saml.force.post.binding': 'true', 'saml_force_name_id_format': 'false', 'saml_name_id_format': 'username',
                        'saml_assertion_consumer_url_post': acs, 'saml_idp_initiated_sso_url_name': 'ssp'}}
    _, found = S.call('GET', f'/admin/realms/{REALM_B}/clients?clientId={cid}', token=tok)
    if found: st, _ = S.call('PUT', f'/admin/realms/{REALM_B}/clients/{found[0]["id"]}', c, tok)
    else: st, _ = S.call('POST', f'/admin/realms/{REALM_B}/clients', c, tok)
    assert st in (201, 204), st

if __name__ == '__main__':
    setup('msc-unseen-ssp', 'http://localhost:5080/module.php/saml/sp/saml2-acs.php/default-sp'); print('ok')
