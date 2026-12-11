"""Keycloak side of the Mattermost case (realm msc-study): the confidential Client msc-unseen-mattermost and its test users.
The Client gets its 'email' claim from the user's lastName (client-level User Property mapper; the shared 'email' scope is
removed from this Client only), because Keycloak validates the email attribute but Mattermost's CVE needs an IdP-asserted
email that is not a valid address. Test values only; idempotent. Prints status lines only."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..', 'msc-drawer-conformance-apps'))
import setup_realm as S
R = '/admin/realms/msc-study'; CID = 'msc-unseen-mattermost'
REDIRECTS = ['http://localhost:5200/signup/openid/complete', 'http://localhost:5201/signup/openid/complete']
PW = S.ENV['TEST_USER_PASSWORD']
# username -> email asserted to Mattermost (via lastName)
USERS = {'mm-carol': 'carol@mm.test',                              # conforming login
         'mm-att-a': 'victim@mm.test:email_to_sso:z',              # attacker IdP user 1 (colon-bearing email)
         'mm-att-b': 'attb@mm.test'}                               # attacker IdP user 2 (bound to the victim)

def main():
    t = S.admin()
    c = {'clientId': CID, 'name': CID, 'enabled': True, 'protocol': 'openid-connect', 'standardFlowEnabled': True,
         'implicitFlowEnabled': False, 'directAccessGrantsEnabled': False, 'serviceAccountsEnabled': False, 'publicClient': False,
         'secret': S.ENV['RP_CLIENT_SECRET'], 'redirectUris': REDIRECTS, 'webOrigins': ['http://localhost:5200', 'http://localhost:5201'],
         'rootUrl': 'http://localhost:5200'}
    st, _ = S.call('POST', R + '/clients', c, t); print('client', st)
    _, cl = S.call('GET', R + '/clients?clientId=' + CID, None, t); uid = cl[0]['id']
    _, ds = S.call('GET', R + f'/clients/{uid}/default-client-scopes', None, t)
    for s in ds or []:
        if s['name'] == 'email': print('remove email scope', S.call('DELETE', R + f"/clients/{uid}/default-client-scopes/{s['id']}", None, t)[0])
    _, ms = S.call('GET', R + f'/clients/{uid}/protocol-mappers/models', None, t)
    have = {m['name'] for m in ms or []}
    mappers = [{'name': 'email-from-lastName', 'protocol': 'openid-connect', 'protocolMapper': 'oidc-usermodel-property-mapper',
                'config': {'user.attribute': 'lastName', 'claim.name': 'email', 'jsonType.label': 'String', 'id.token.claim': 'true',
                           'access.token.claim': 'true', 'userinfo.token.claim': 'true'}},
               {'name': 'email-verified-true', 'protocol': 'openid-connect', 'protocolMapper': 'oidc-hardcoded-claim-mapper',
                'config': {'claim.name': 'email_verified', 'claim.value': 'true', 'jsonType.label': 'boolean', 'id.token.claim': 'true',
                           'access.token.claim': 'true', 'userinfo.token.claim': 'true'}}]
    for m in mappers:
        if m['name'] not in have: print('mapper', m['name'], S.call('POST', R + f'/clients/{uid}/protocol-mappers/models', m, t)[0])
    for u, mail in USERS.items():
        body = {'username': u, 'enabled': True, 'firstName': u, 'lastName': mail, 'email': u + '@kc.test', 'emailVerified': True,
                'requiredActions': [],
                'credentials': [{'type': 'password', 'value': PW, 'temporary': False}]}
        st, _ = S.call('POST', R + '/users', body, t)
        if st == 409:
            _, f = S.call('GET', R + '/users?exact=true&username=' + u, None, t)
            st = S.call('PUT', R + f"/users/{f[0]['id']}", {'firstName': u, 'lastName': mail, 'email': u + '@kc.test', 'emailVerified': True,
                                                         'requiredActions': []}, t)[0]
        print('user', u, st)

if __name__ == '__main__': main()
