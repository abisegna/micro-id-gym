"""Deployment of Admidio as a SAML IdP for I6 (CVE-2026-41669) and I7 (CVE-2026-41670), affected v5.0.8 and fixed v5.0.9.
Official images admidio/admidio:v5.0.8 and :v5.0.9 (their SAMLService.php is identical to the release tags), one
MariaDB container with one database per release. Installation through Admidio's own web installer (organization +
administrator), then the SSO configuration that an administrator makes in Admidio's SSO settings, written to the
database: SAML enabled, an IdP signing key, and two SP registrations with the certificate of the scripted SP
(clients/admidio_sp.py):
  - http://localhost:5122/sp-signed  ACS http://localhost:5122/acs  "require signed AuthnRequests" on (I6)
  - http://localhost:5122/sp         ACS http://localhost:5122/acs  "require signed AuthnRequests" off (I7)
Both releases get the same configuration. Test values only (generated, in .deps/admidio/.env).
Usage: python servers/admidio_setup.py up|down"""
import os, re, subprocess, sys, time, uuid
import requests

HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
DEPS = os.path.join(ROOT, '.deps', 'admidio')
RELEASES = {'5.0.8': 5120, '5.0.9': 5121}
NET, DB = 'msc-idp-admidio-net', 'msc-idp-admidio-db'
SP_HOST = 'localhost:5122'
SP_ENTITIES = {f'http://{SP_HOST}/sp-signed': 1, f'http://{SP_HOST}/sp': 0}   # entity ID -> require signed requests
ACS = f'http://{SP_HOST}/acs'


def name(rel): return 'msc-idp-admidio-' + rel.replace('.', '')          # 5.0.8 -> msc-idp-admidio-508
def dbname(rel): return 'admidio' + rel.replace('.', '')


def env():
    p = os.path.join(DEPS, '.env')
    if not os.path.exists(p):
        os.makedirs(DEPS, exist_ok=True)
        h = lambda: subprocess.run(['openssl', 'rand', '-hex', '12'], capture_output=True, text=True).stdout.strip()
        open(p, 'w').write(f'DBPW={h()}\nROOTPW={h()}\nADMPW=Msc-{h()[:12]}!\n'); os.chmod(p, 0o600)
    return dict(l.strip().split('=', 1) for l in open(p) if '=' in l)


def keypair(stem, cn):
    key, crt = os.path.join(DEPS, stem + '.key'), os.path.join(DEPS, stem + '.crt')
    if not os.path.exists(crt):
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', crt, '-days', '3650',
                        '-subj', '/CN=' + cn], check=True, capture_output=True)
    return key, crt


def sh(*a, check=True): return subprocess.run(list(a), capture_output=True, text=True, check=check)
def exists(c): return sh('docker', 'ps', '-a', '-q', '-f', f'name=^{c}$').stdout.strip() != ''


def sql(e, db, q):
    return sh('docker', 'exec', '-i', DB, 'mariadb', '-uroot', '-p' + e['ROOTPW'], '-N', '-B', db, '-e', q).stdout


def q(s): return "'" + s.replace('\\', '\\\\').replace("'", "''") + "'"


def install(rel, port, e):
    base = f'http://localhost:{port}'
    s = requests.Session(); s.trust_env = False
    tok = lambda t: re.search(r'name="adm_csrf_token"[^>]*value="([^"]+)"', t).group(1)
    r = s.get(base + '/install/index.php', timeout=60)
    if 'create_organization' not in r.url: return            # already installed
    B = base + '/install/installation.php'
    r = s.post(B + '?step=create_organization&mode=check', data={'adm_csrf_token': tok(r.text), 'adm_organization_shortname': 'MSC',
               'adm_organization_longname': 'MSC Test', 'adm_organization_email': 'admin@example.test', 'adm_organization_timezone': 'Europe/Rome'})
    r = s.get(r.json()['url'])
    r = s.post(B + '?step=create_administrator&mode=check', data={'adm_csrf_token': tok(r.text), 'adm_user_last_name': 'Admin',
               'adm_user_first_name': 'Test', 'adm_user_email': 'admin@example.test', 'adm_user_login': 'admin',
               'adm_user_password': e['ADMPW'], 'adm_user_password_confirm': e['ADMPW']}, timeout=300)
    assert 'installation_successful' in r.text, r.text[:300]


def configure(rel, e):
    db = dbname(rel)
    if sql(e, db, "SELECT COUNT(*) FROM adm_saml_clients").strip() == str(len(SP_ENTITIES)): return
    ikey, icrt = keypair('idp', 'admidio-idp-test')
    _, scrt = keypair('sp', 'msc-sp-test')
    priv = open(ikey).read(); crt = open(icrt).read()
    pub = sh('openssl', 'x509', '-in', icrt, '-pubkey', '-noout').stdout
    sql(e, db, f"INSERT INTO adm_sso_keys (key_uuid, key_org_id, key_name, key_algorithm, key_private, key_public, key_certificate, key_usr_id_create) "
               f"VALUES ({q(str(uuid.uuid4()))}, 1, 'msc-test-key', 'RSA', {q(priv)}, {q(pub)}, {q(crt)}, 2)")
    kid = sql(e, db, "SELECT MAX(key_id) FROM adm_sso_keys").strip()
    for k, v in (('sso_saml_enabled', '1'), ('sso_saml_signing_key', kid), ('sso_saml_encryption_key', kid)):
        sql(e, db, f"UPDATE adm_preferences SET prf_value={q(v)} WHERE prf_org_id=1 AND prf_name={q(k)}")
    spcrt = open(scrt).read()
    for ent, signed in SP_ENTITIES.items():
        sql(e, db, "INSERT INTO adm_saml_clients (smc_uuid, smc_org_id, smc_client_id, smc_client_name, smc_enabled, smc_acs_url, "
                   "smc_x509_certificate, smc_userid_field, smc_field_mapping, smc_sign_assertions, smc_encrypt_assertions, "
                   "smc_require_auth_signed, smc_validate_signatures, smc_usr_id_create) VALUES "
                   f"({q(str(uuid.uuid4()))}, 1, {q(ent)}, {q('MSC test SP ' + ent.rsplit('/', 1)[1])}, 1, {q(ACS)}, {q(spcrt)}, "
                   f"'usr_login_name', {q('{\"email\":\"EMAIL\",\"firstname\":\"FIRST_NAME\"}')}, 1, 0, {signed}, 1, 2)")


def up():
    e = env()
    if sh('docker', 'network', 'ls', '-q', '-f', f'name=^{NET}$').stdout.strip() == '':
        sh('docker', 'network', 'create', NET)
    if not exists(DB):
        sh('docker', 'run', '-d', '--name', DB, '--network', NET, '--network-alias', 'admidio-db', '-e', 'MARIADB_ROOT_PASSWORD=' + e['ROOTPW'],
           '-e', 'MARIADB_USER=admidio', '-e', 'MARIADB_PASSWORD=' + e['DBPW'], 'mariadb:11')
    else: sh('docker', 'start', DB)
    for _ in range(60):
        if sh('docker', 'exec', DB, 'mariadb', '-uroot', '-p' + e['ROOTPW'], '-e', 'SELECT 1', check=False).returncode == 0: break
        time.sleep(2)
    for rel in RELEASES:
        sh('docker', 'exec', DB, 'mariadb', '-uroot', '-p' + e['ROOTPW'], '-e',
           f"CREATE DATABASE IF NOT EXISTS {dbname(rel)}; GRANT ALL ON {dbname(rel)}.* TO 'admidio'@'%';")
    for rel, port in RELEASES.items():
        if not exists(name(rel)):
            sh('docker', 'run', '-d', '--name', name(rel), '--network', NET, '-p', f'127.0.0.1:{port}:8080',
               '-e', 'ADMIDIO_DB_HOST=admidio-db:3306', '-e', 'ADMIDIO_DB_NAME=' + dbname(rel), '-e', 'ADMIDIO_DB_USER=admidio',
               '-e', 'ADMIDIO_DB_PASSWORD=' + e['DBPW'], '-e', f'ADMIDIO_ROOT_PATH=http://localhost:{port}', 'admidio/admidio:v' + rel)
        else: sh('docker', 'start', name(rel))
    for rel, port in RELEASES.items():
        for _ in range(150):
            try: requests.get(f'http://localhost:{port}/', timeout=3, allow_redirects=False); break
            except Exception: time.sleep(2)
        install(rel, port, e)
        configure(rel, e)
    print('up')


def down():
    for c in [name(r) for r in RELEASES] + [DB]:
        if exists(c): sh('docker', 'rm', '-f', '-v', c)
    sh('docker', 'network', 'rm', NET, check=False)
    print('down')


if __name__ == '__main__':
    {'up': up, 'down': down}[sys.argv[1]]()
