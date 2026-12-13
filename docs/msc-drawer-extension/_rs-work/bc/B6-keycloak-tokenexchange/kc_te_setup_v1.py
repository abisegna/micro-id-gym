"""Own Keycloak for B6/B4 (container msc-bc-kc2 on msc-bc-net, HTTP on 8080 inside, published 127.0.0.1:12301).
Realm 'bcte' has a confidential client 'exch' (service account + standard token exchange), a public client 'login'
for the direct access grant, and a low-privilege user alice. The service account of 'exch' holds the realm role
'privileged'; alice does not. Keys/passwords generated at run time under the scratch dir; nothing secret in the repo.
Usage: python3 kc_te_setup.py <scratch dir> <image> up|down"""
import json, os, secrets, subprocess, sys, time, urllib.request
S, IMAGE, CMD = sys.argv[1], sys.argv[2], sys.argv[3]
NAME, NET, PORT = 'msc-bc-kc2', 'msc-bc-net', 12301


def sh(*a):
    return subprocess.run(a, capture_output=True, text=True)


if CMD == 'down':
    sh('docker', 'rm', '-f', NAME)
    sys.exit(0)
os.makedirs(S + '/kc2', exist_ok=True)
pw = {'admin': secrets.token_urlsafe(12), 'alice': secrets.token_urlsafe(12), 'exch': secrets.token_urlsafe(16)}
json.dump(pw, open(S + '/kc2/pw.json', 'w'))


def mapper(name, kind, cfg):
    c = {'claim.name': name, 'jsonType.label': 'String', 'access.token.claim': 'true', 'id.token.claim': 'true'}
    c.update(cfg)
    return {'name': name, 'protocol': 'openid-connect', 'protocolMapper': kind, 'config': c}

# a large user attribute so that alice's own access token can be made to exceed 4000 chars when needed
bigmap = mapper('pad', 'oidc-usermodel-attribute-mapper', {'user.attribute': 'pad', 'multivalued': 'false', 'aggregate.attrs': 'false'})
realm = {'realm': 'bcte', 'enabled': True, 'sslRequired': 'none', 'accessTokenLifespan': 600,
         'roles': {'realm': [{'name': 'privileged'}, {'name': 'basic'}]},
         'clients': [
             {'clientId': 'login', 'publicClient': True, 'directAccessGrantsEnabled': True, 'standardFlowEnabled': True,
              'redirectUris': ['http://localhost/*'], 'fullScopeAllowed': True,
              'protocolMappers': [mapper('aud-exch', 'oidc-audience-mapper', {'included.client.audience': 'exch', 'access.token.claim': 'true', 'id.token.claim': 'false'}), bigmap]},
             {'clientId': 'exch', 'publicClient': False, 'secret': pw['exch'], 'serviceAccountsEnabled': True,
              'directAccessGrantsEnabled': True, 'standardFlowEnabled': False, 'fullScopeAllowed': True,
              'redirectUris': ['http://localhost/*'],
              'attributes': {'standard.token.exchange.enabled': 'true'}}],
         'users': [
             {'username': 'alice', 'enabled': True, 'email': 'alice@example.org', 'emailVerified': True,
              'firstName': 'Alice', 'lastName': 'T', 'requiredActions': [], 'attributes': {'pad': ['x' * 50]}, 'realmRoles': ['basic'],
              'credentials': [{'type': 'password', 'value': pw['alice'], 'temporary': False}]},
             {'username': 'service-account-exch', 'enabled': True, 'serviceAccountClientId': 'exch',
              'realmRoles': ['privileged']}]}
os.makedirs(S + '/kc2/import', exist_ok=True)
json.dump(realm, open(S + '/kc2/import/realm.json', 'w'))
sh('docker', 'network', 'create', NET)
sh('docker', 'rm', '-f', NAME)
r = sh('docker', 'run', '-d', '--name', NAME, '--network', NET, '-p', '127.0.0.1:%d:8080' % PORT,
       '-v', S + '/kc2/import:/opt/keycloak/data/import:ro',
       '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=admin', '-e', 'KC_BOOTSTRAP_ADMIN_PASSWORD=' + pw['admin'],
       '-e', 'KC_HTTP_ENABLED=true', '-e', 'KC_HOSTNAME_STRICT=false',
       IMAGE, 'start-dev', '--import-realm', '--features=admin-fine-grained-authz,token-exchange')
print(r.stdout.strip()[:12], r.stderr.strip()[:200])
for i in range(90):
    try:
        urllib.request.urlopen('http://localhost:%d/realms/bcte/.well-known/openid-configuration' % PORT, timeout=3)
        print('ready after', i * 2, 's'); break
    except Exception:
        time.sleep(2)
else:
    print('NOT ready'); print(sh('docker', 'logs', '--tail', '30', NAME).stderr[-1500:]); sys.exit(1)
