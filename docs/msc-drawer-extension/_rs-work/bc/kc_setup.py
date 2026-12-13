"""Own Keycloak of tag bc (container msc-bc-kc on the Docker network msc-bc-net, HTTPS on 443 inside the network,
published on 127.0.0.1:12300). Realm 'bc' is imported at start. Keys, certificate and passwords are generated at run
time in the scratch directory given as argument; nothing secret is written to the repository.
Usage: python3 kc_setup.py <scratch dir> up|down"""
import json, os, secrets, subprocess, sys, time, urllib.request, ssl
S, CMD = sys.argv[1], sys.argv[2]
NAME, NET, PORT = 'msc-bc-kc', 'msc-bc-net', 12300


def sh(*a, **k):
    return subprocess.run(a, capture_output=True, text=True, **k)


def mapper(name, kind, cfg):
    c = {'claim.name': name, 'jsonType.label': 'String', 'multivalued': 'true', 'access.token.claim': 'true',
         'id.token.claim': 'true', 'userinfo.token.claim': 'true'}
    c.update(cfg)
    return {'name': name, 'protocol': 'openid-connect', 'protocolMapper': kind, 'config': c}


def client(cid):
    ui = {'access.token.claim': 'false', 'id.token.claim': 'false'}
    return {'clientId': cid, 'publicClient': True, 'directAccessGrantsEnabled': True, 'standardFlowEnabled': True,
            'redirectUris': ['http://localhost/*'], 'fullScopeAllowed': True,
            'protocolMappers': [mapper('roles', 'oidc-usermodel-realm-role-mapper', {}),
                                mapper('groups', 'oidc-group-membership-mapper', {'full.path': 'false'}),
                                # the audience of the realm's API, the same for the clients of the realm
                                {'name': 'aud-api', 'protocol': 'openid-connect', 'protocolMapper': 'oidc-audience-mapper',
                                 'config': {'included.custom.audience': 'parse-api', 'access.token.claim': 'true', 'id.token.claim': 'false'}},
                                # a "data" object in the userinfo answer: parse-server < 8.6.18 reads response.data.sub,
                                # response.data.roles and response.data.groups (see B1-parse-server/CASE.md)
                                mapper('data.roles', 'oidc-usermodel-realm-role-mapper', ui),
                                mapper('data.groups', 'oidc-group-membership-mapper', dict(ui, **{'full.path': 'false'})),
                                mapper('data.sub', 'oidc-usermodel-property-mapper', dict(ui, **{'user.attribute': 'id', 'multivalued': 'false'}))]}


if CMD == 'down':
    sh('docker', 'rm', '-f', NAME)
    sys.exit(0)
os.makedirs(S + '/kc', exist_ok=True)
if not os.path.exists(S + '/kc/cert.pem'):
    sh('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '3', '-subj', '/CN=' + NAME,
       '-addext', 'subjectAltName=DNS:' + NAME + ',DNS:localhost', '-keyout', S + '/kc/key.pem', '-out', S + '/kc/cert.pem')
    os.chmod(S + '/kc/key.pem', 0o644)
pw = {'admin': secrets.token_urlsafe(12), 'alice': secrets.token_urlsafe(12), 'bob': secrets.token_urlsafe(12)}
json.dump(pw, open(S + '/kc/pw.json', 'w'))
extra = json.load(open(S + '/kc/extra-clients.json')) if os.path.exists(S + '/kc/extra-clients.json') else []
realm = {'realm': 'bc', 'enabled': True, 'sslRequired': 'none', 'accessTokenLifespan': 300,
         'roles': {'realm': [{'name': 'user'}]}, 'groups': [{'name': 'g1'}],
         'clients': [client('parse-app'), client('other-app')] + extra,
         'users': [{'username': u, 'enabled': True, 'email': u + '@example.org', 'emailVerified': True, 'firstName': u,
                    'lastName': 'T', 'realmRoles': ['user'], 'groups': ['/g1'],
                    'credentials': [{'type': 'password', 'value': pw[u], 'temporary': False}]} for u in ('alice', 'bob')]}
os.makedirs(S + '/kc/import', exist_ok=True)
json.dump(realm, open(S + '/kc/import/realm.json', 'w'))
sh('docker', 'network', 'create', NET)
sh('docker', 'rm', '-f', NAME)
image = sys.argv[3] if len(sys.argv) > 3 else 'quay.io/keycloak/keycloak:26.4.0'
r = sh(*(['docker', 'run', '-d', '--name', NAME, '--network', NET, '-p', '127.0.0.1:%d:443' % PORT,
       '-v', S + '/kc:/tls:ro', '-v', S + '/kc/import:/opt/keycloak/data/import:ro',
       '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=admin', '-e', 'KC_BOOTSTRAP_ADMIN_PASSWORD=' + pw['admin'],
       image, 'start-dev', '--import-realm', '--https-port=443', '--https-certificate-file=/tls/cert.pem',
       '--https-certificate-key-file=/tls/key.pem', '--hostname=https://' + NAME] + sys.argv[4:]))
print(r.stdout.strip()[:12], r.stderr.strip()[:300])
ctx = ssl._create_unverified_context()
for i in range(90):
    try:
        urllib.request.urlopen('https://localhost:%d/realms/bc/.well-known/openid-configuration' % PORT, context=ctx, timeout=3)
        print('keycloak ready after', i * 2, 's')
        break
    except Exception:
        time.sleep(2)
else:
    print('keycloak NOT ready')
    sys.exit(1)
