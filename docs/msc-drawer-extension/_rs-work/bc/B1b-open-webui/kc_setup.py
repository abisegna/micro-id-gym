"""Keycloak realm 'owui' for the open-webui B1 case (container msc-bc-kc3 on msc-bc-net, HTTP 8080 inside, published
127.0.0.1:12301; issuer is the container name so open-webui, the driver and the Logger all agree). Clients:
'openwebui' (confidential, standard flow + direct access grant, the trusted client of the deployment) and 'other-app'
(confidential, direct access grant, the client the attack token is minted for). User alice. Secrets in the scratch dir.
Usage: python3 kc_setup.py <scratch dir> <image> up|down"""
import json, os, secrets, subprocess, sys, time, urllib.request
S, IMAGE, CMD = sys.argv[1], sys.argv[2], sys.argv[3]
NAME, NET, PORT = 'msc-bc-kc3', 'msc-bc-net', 12301
def sh(*a): return subprocess.run(a, capture_output=True, text=True)
if CMD == 'down':
    sh('docker', 'rm', '-f', NAME); sys.exit(0)
os.makedirs(S + '/kc3', exist_ok=True)
pw = {'admin': secrets.token_urlsafe(12), 'alice': secrets.token_urlsafe(12),
      'openwebui': secrets.token_urlsafe(16), 'other-app': secrets.token_urlsafe(16)}
json.dump(pw, open(S + '/kc3/pw.json', 'w'))
def client(cid, redirects):
    return {'clientId': cid, 'publicClient': False, 'secret': pw[cid], 'directAccessGrantsEnabled': True,
            'standardFlowEnabled': True, 'redirectUris': redirects, 'fullScopeAllowed': True, 'webOrigins': ['*'],
            'protocolMappers': [{'name': 'aud', 'protocol': 'openid-connect', 'protocolMapper': 'oidc-audience-mapper',
                                 'config': {'included.custom.audience': 'owui-api', 'access.token.claim': 'true', 'id.token.claim': 'false'}}]}
realm = {'realm': 'owui', 'enabled': True, 'sslRequired': 'none', 'accessTokenLifespan': 1200,
         'clients': [client('openwebui', ['http://msc-bc-owui:8080/*', 'http://localhost:12314/*']),
                     client('other-app', ['http://localhost/*'])],
         'users': [{'username': 'alice', 'enabled': True, 'email': 'alice@example.org', 'emailVerified': True,
                    'firstName': 'Alice', 'lastName': 'T', 'requiredActions': [],
                    'credentials': [{'type': 'password', 'value': pw['alice'], 'temporary': False}]}]}
os.makedirs(S + '/kc3/import', exist_ok=True); json.dump(realm, open(S + '/kc3/import/realm.json', 'w'))
sh('docker', 'network', 'create', NET); sh('docker', 'rm', '-f', NAME)
r = sh('docker', 'run', '-d', '--name', NAME, '--network', NET, '-p', '127.0.0.1:%d:8080' % PORT,
       '-v', S + '/kc3/import:/opt/keycloak/data/import:ro',
       '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=admin', '-e', 'KC_BOOTSTRAP_ADMIN_PASSWORD=' + pw['admin'],
       '-e', 'KC_HTTP_ENABLED=true', '-e', 'KC_HOSTNAME=http://msc-bc-kc3:8080', '-e', 'KC_HOSTNAME_STRICT=false',
       IMAGE, 'start-dev', '--import-realm')
print(r.stdout.strip()[:12], r.stderr.strip()[:200])
for i in range(90):
    try:
        urllib.request.urlopen('http://localhost:%d/realms/owui/.well-known/openid-configuration' % PORT, timeout=3)
        print('ready after', i * 2, 's'); break
    except Exception: time.sleep(2)
else:
    print('NOT ready', sh('docker','logs','--tail','20',NAME).stderr[-800:]); sys.exit(1)
