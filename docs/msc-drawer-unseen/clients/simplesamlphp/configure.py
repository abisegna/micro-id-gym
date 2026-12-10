"""Configures an unchanged SimpleSAMLphp release (DIR) as an SP that trusts two IdPs (Keycloak realms msc-study = A
and msc-study-b = B) and sends SP-initiated logins to A (login.php selects A with saml:idp; no fixed idp in the authsource, as a multi-IdP SP). Adds public/login.php (starts the login, returns to /app.php)
and public/app.php (shows the user and the authenticating IdP). Usage: configure.py DIR"""
import os, re, secrets, sys, urllib.request
D = sys.argv[1]; KC = 'http://localhost:8080/realms/'
def cert(realm):
    x = urllib.request.urlopen(KC + realm + '/protocol/saml/descriptor', timeout=10).read().decode()
    return re.findall(r'X509Certificate>([^<]+)<', x)[0]
c = open(os.path.join(D, 'config', 'config.php.dist')).read()
for k, v in {'baseurlpath': "'http://localhost:5080/'", 'secretsalt': repr(secrets.token_hex(16)), 'auth.adminpassword': repr(secrets.token_hex(12)),
             'logging.handler': "'errorlog'", 'timezone': "'UTC'"}.items():
    c, n = re.subn(rf"^(\s*)'{re.escape(k)}' => [^\n]*,", rf"\1'{k}' => {v},", c, count=1, flags=re.M); assert n == 1, k
open(os.path.join(D, 'config', 'config.php'), 'w').write(c)
open(os.path.join(D, 'config', 'authsources.php'), 'w').write("""<?php
$config = [
    'admin' => ['core:AdminPassword'],
    'default-sp' => ['saml:SP', 'entityID' => 'msc-unseen-ssp'],
];
""")
md = "<?php\n"
for r in ('msc-study', 'msc-study-b'):
    md += f"""$metadata['{KC}{r}'] = [
    'entityid' => '{KC}{r}',
    'SingleSignOnService' => [['Binding' => 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect', 'Location' => '{KC}{r}/protocol/saml']],
    'certData' => '{cert(r)}',
];
"""
open(os.path.join(D, 'metadata', 'saml20-idp-remote.php'), 'w').write(md)
open(os.path.join(D, 'public', 'login.php'), 'w').write("""<?php
require_once __DIR__ . '/../src/_autoload.php';
$as = new \\SimpleSAML\\Auth\\Simple('default-sp');
$as->requireAuth(['ReturnTo' => 'http://localhost:5080/app.php', 'saml:idp' => 'http://localhost:8080/realms/msc-study']);
header('Location: /app.php');
""")
open(os.path.join(D, 'public', 'app.php'), 'w').write("""<?php
require_once __DIR__ . '/../src/_autoload.php';
$as = new \\SimpleSAML\\Auth\\Simple('default-sp');
if (!$as->isAuthenticated()) { http_response_code(401); echo 'not logged in'; exit; }
$n = $as->getAuthData('saml:sp:NameID');
echo 'Login completed. Logged in as ' . htmlspecialchars(is_object($n) ? (method_exists($n, 'getContent') ? $n->getContent() : $n->getValue()) : '?') . ' via ' . htmlspecialchars((string) $as->getAuthData('saml:sp:IdP'));
""")
print('configured', D)
