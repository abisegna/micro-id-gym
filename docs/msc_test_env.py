"""Test credentials of the MSC Drawer evaluation harnesses, read from the environment.

No password or secret is stored in the repository. Before running a harness, export:
  MSC_TEST_PASSWORD  password of every test user account (Keycloak/IdP users, Mattermost, Admidio, databases, ...);
                     some apps enforce a policy: choose one with upper and lower case letters, a digit and a symbol
  MSC_TEST_SECRET    every client secret, signing secret, admin client secret and app secret that is a fixed value
Values that the harnesses generate at runtime (os.urandom, secrets.token_*) are not affected.

Usage from a script in docs/msc-drawer-*/...:
  sys.path.insert(0, <path of docs/>); import msc_test_env; msc_test_env.password(), msc_test_env.secret()"""
import os
import sys


def _get(name, what):
    v = os.environ.get(name)
    if not v:
        sys.exit(f'{name} is not set: export {name}=<{what}> before running the MSC Drawer harness '
                 '(see docs/msc_test_env.py)')
    return v


def password():
    """Password of all test user accounts (MSC_TEST_PASSWORD)."""
    return _get('MSC_TEST_PASSWORD', 'test user password')


def secret():
    """Client secret / signing secret / app secret of all test deployments (MSC_TEST_SECRET)."""
    return _get('MSC_TEST_SECRET', 'test client secret')
