"""Configures the running authentik as a SAML Service Provider (SAML Source) that delegates to the local
Keycloak 26 (realm msc-study). Idempotent. Reads the bootstrap token from .env; prints no secrets.

- uploads Keycloak's realm SAML signing certificate as a CertificateKeyPair (so authentik verifies the
  assertion signature, as the patched release also does);
- creates a SAML Source 'kc' with that certificate as the verification certificate, SSO over HTTP-Redirect,
  bound to the default source enrollment/authentication flows.

Prints the Source's SP EntityID (issuer) and ACS URL, to register as a SAML client in Keycloak.
"""
import json, os, re, urllib.request, urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
ENV = dict(l.strip().split('=', 1) for l in open(os.path.join(HERE, '.env')) if '=' in l and not l.startswith('#'))
AK = os.environ.get('AK_URL', 'http://localhost:9100')
KC = os.environ.get('KC_URL', 'http://localhost:8080')
REALM = 'msc-study'
TOKEN = ENV['AUTHENTIK_BOOTSTRAP_TOKEN']
SLUG = 'kc'
ISSUER = AK + '/source/saml/kc/metadata/'   # the SP EntityID authentik presents to Keycloak (port follows AK_URL)


def api(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(AK + path, data=data, method=method)
    req.add_header('Authorization', 'Bearer ' + TOKEN)
    if data:
        req.add_header('Content-Type', 'application/json')
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read()
            return r.status, json.loads(raw) if raw and raw[:1] in (b'{', b'[') else None
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or '{}')


def flow_pk(slug):
    _, d = api('GET', f'/api/v3/flows/instances/?slug={slug}')
    return d['results'][0]['pk']


# 1. Keycloak realm SAML signing certificate -> PEM
desc = urllib.request.urlopen(KC + f'/realms/{REALM}/protocol/saml/descriptor', timeout=30).read().decode()
b64 = re.search(r'<ds:X509Certificate>([^<]+)</ds:X509Certificate>', desc).group(1).strip()
pem = '-----BEGIN CERTIFICATE-----\n' + '\n'.join(b64[i:i + 64] for i in range(0, len(b64), 64)) + '\n-----END CERTIFICATE-----'

# 2. upload (or reuse) the certificate in authentik
_, kps = api('GET', '/api/v3/crypto/certificatekeypairs/?name=keycloak-msc-study-saml')
if kps['results']:
    kp = kps['results'][0]['pk']
else:
    st, kp_obj = api('POST', '/api/v3/crypto/certificatekeypairs/',
                     {'name': 'keycloak-msc-study-saml', 'certificate_data': pem})
    assert st in (200, 201), kp_obj
    kp = kp_obj['pk']
print('verification certificate pk:', kp)

# 3. create (or update) the SAML Source
src = {
    'name': 'Keycloak SAML', 'slug': SLUG, 'enabled': True,
    'authentication_flow': flow_pk('default-source-authentication'),
    'enrollment_flow': flow_pk('default-source-enrollment'),
    'pre_authentication_flow': flow_pk('default-source-pre-authentication'),
    'sso_url': KC + f'/realms/{REALM}/protocol/saml',
    'slo_url': KC + f'/realms/{REALM}/protocol/saml',
    'issuer': ISSUER,
    'binding_type': 'REDIRECT',
    'verification_kp': kp,
    'signed_response': True,
    'signed_assertion': False,
    'name_id_policy': 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified',
    'user_matching_mode': 'username_link',
    'digest_algorithm': 'http://www.w3.org/2001/04/xmlenc#sha256',
    'signature_algorithm': 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
    'allow_idp_initiated': True,
}
_, existing = api('GET', f'/api/v3/sources/saml/?slug={SLUG}')
if existing['results']:
    st, obj = api('PATCH', f'/api/v3/sources/saml/{existing["results"][0]["slug"]}/', src)
else:
    st, obj = api('POST', '/api/v3/sources/saml/', src)
assert st in (200, 201), obj
print('SAML Source:', obj['slug'], 'HTTP', st)
print('SP EntityID (issuer):', ISSUER)
print('ACS URL:', AK + f'/source/saml/{SLUG}/acs/')
print('metadata:', AK + f'/source/saml/{SLUG}/metadata/')
