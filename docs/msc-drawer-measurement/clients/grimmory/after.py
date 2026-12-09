#!/usr/bin/env python3
"""One-shot set-up of grimmory v3.5.1 for the measurement (NOT yet run).

Does with the app's own REST API what the first-run page and the OIDC settings dialog do in the browser:
1. POST /api/v1/setup creates the first admin (SetupController L35-L46; the app cannot be used before it);
2. POST /api/v1/auth/login with that admin gives an access token (AuthenticationController L55);
3. PUT /api/v1/settings (admin only, AppSettingController L49-L55) stores the OIDC provider, its client secret,
   auto-provisioning of new OIDC users, and enables OIDC (AppSettingKey L12-L16).
Standard library only. Usage: python3 after.py http://localhost:4147 <client secret> <admin password>
"""
import json
import sys
import time
import urllib.error
import urllib.request

BASE, SECRET, ADMIN_PW = sys.argv[1].rstrip('/'), sys.argv[2], sys.argv[3]
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
opener.addheaders = [('User-Agent', 'msc-setup')]


def call(method, path, body=None, token=None):
    headers = {'Content-Type': 'application/json'}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    req = urllib.request.Request(BASE + path, method=method, headers=headers,
                                 data=None if body is None else json.dumps(body).encode())
    with opener.open(req, timeout=60) as r:
        raw = r.read().decode()
        return json.loads(raw) if raw.strip().startswith(('{', '[')) else raw


for _ in range(180):
    try:
        call('GET', '/api/v1/healthcheck'); break
    except urllib.error.HTTPError as e:
        if e.code < 500:
            break
    except Exception:
        pass
    time.sleep(1)

call('POST', '/api/v1/setup', {'username': 'admin', 'email': 'admin@example.org', 'name': 'Admin', 'password': ADMIN_PW})
token = call('POST', '/api/v1/auth/login', {'username': 'admin', 'password': ADMIN_PW})['accessToken']
call('PUT', '/api/v1/settings', [
    {'name': 'OIDC_PROVIDER_DETAILS', 'value': {
        'providerName': 'Keycloak', 'clientId': 'msc-m-grimmory',
        'issuerUri': 'http://localhost:8080/realms/msc-study', 'scopes': 'openid email profile',
        'claimMapping': {'username': 'preferred_username', 'name': 'name', 'email': 'email', 'groups': 'groups'}}},
    {'name': 'OIDC_PROVIDER_CLIENT_SECRET', 'value': SECRET},
    {'name': 'OIDC_AUTO_PROVISION_DETAILS', 'value': {'enableAutoProvisioning': True, 'allowLocalAccountLinking': True,
                                                      'defaultPermissions': [], 'defaultLibraryIds': []}},
    {'name': 'OIDC_ENABLED', 'value': True},
], token)
print('grimmory OIDC configured')
