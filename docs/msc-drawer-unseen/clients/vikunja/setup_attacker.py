"""Keycloak user of the attacker for the Vikunja case: the email claim carries the victim's email, not verified
(emailVerified false). Password: the test password of the .env file. Idempotent."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'evaluation'))
import runner as R
S = R.setup_realm
USER, VICTIM_EMAIL = 'vk-attacker', 'victim@vikunja.test'

def setup():
    tok = S.admin()
    _, users = S.call('GET', f'/admin/realms/msc-study/users?username={USER}&exact=true', token=tok)
    body = {'username': USER, 'enabled': True, 'email': VICTIM_EMAIL, 'emailVerified': False, 'firstName': 'vk', 'lastName': 'attacker',
            'credentials': [{'type': 'password', 'value': S.ENV['TEST_USER_PASSWORD'], 'temporary': False}], 'requiredActions': []}
    if users: st, _ = S.call('PUT', f'/admin/realms/msc-study/users/{users[0]["id"]}', body, tok)
    else: st, _ = S.call('POST', '/admin/realms/msc-study/users', body, tok)
    assert st in (201, 204), st

if __name__ == '__main__':
    setup(); print('ok')
