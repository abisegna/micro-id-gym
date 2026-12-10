"""Configures a SimpleSAMLphp tree (DIR) as an SP that trusts two IdPs and receives the Response with the
HTTP-Artifact binding (SAML Bindings 3.6): IdP A = Keycloak realm msc-study (artifact resolution at
/realms/msc-study/protocol/saml/resolve), IdP B = attacker_idp.py (artifact resolution over TLS at
https://localhost:8704/ars, signing certificate cert.pem). The SP sends its artifact resolution through the MSC Logger
proxy (saml.SOAPClient.proxyhost/proxyport, listener 8082 of the SP).
KIND ssp: the SP of the release (saml:SP, ACS module.php/saml/sp/saml2-acs.php/default-sp), as in an unchanged
SimpleSAMLphp release (CVE 13, simplesamlphp/saml2-legacy). KIND lib: an ACS page built on the HTTP-Artifact binding
of simplesamlphp/saml2 v6 (public/artifact-acs.php: SimpleSAML\\SAML2\\Binding\\HTTPArtifact::receive, which from
6.2.2 verifies the signature of the embedded Response; the page takes the message it returns as verified and logs in
its NameID) (CVE 14). Both: public/login.php (SP-initiated login at A), public/app.php (shows the user and the IdP).
Usage: configure_sp.py DIR KIND"""
import os, re, secrets, subprocess, sys, urllib.request
D, KIND = sys.argv[1], sys.argv[2]
HERE = os.path.dirname(os.path.abspath(__file__))
KC = 'http://localhost:8080/realms/'; A = KC + 'msc-study'; B = 'http://localhost:8703/idp-b'
ART = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact'; SOAP = 'urn:oasis:names:tc:SAML:2.0:bindings:SOAP'
ENTITY = {'ssp': 'msc-unseen-ssp-art', 'lib': 'urn:msc-unseen:saml2-art'}[KIND]
ACS = {'ssp': 'http://localhost:5080/module.php/saml/sp/saml2-acs.php/default-sp', 'lib': 'http://localhost:5080/artifact-acs.php'}[KIND]
x = urllib.request.urlopen(A + '/protocol/saml/descriptor', timeout=10).read().decode()
cert_a = re.findall(r'X509Certificate>([^<]+)<', x)[0]
cert_b = ''.join(l for l in open(os.path.join(HERE, 'cert.pem')).read().splitlines() if 'CERTIFICATE' not in l)
c = open(os.path.join(D, 'config', 'config.php.dist')).read()
for k, v in {'baseurlpath': "'http://localhost:5080/'", 'secretsalt': repr(secrets.token_hex(16)), 'auth.adminpassword': repr(secrets.token_hex(12)),
             'logging.handler': "'errorlog'", 'logging.level': 'SimpleSAML\\Logger::DEBUG', 'timezone': "'UTC'"}.items():
    c, n = re.subn(rf"^(\s*)'{re.escape(k)}' => [^\n]*,", lambda m: f"{m.group(1)}'{k}' => {v},", c, count=1, flags=re.M); assert n == 1, k
open(os.path.join(D, 'config', 'config.php'), 'w').write(c)
open(os.path.join(D, 'config', 'authsources.php'), 'w').write(f"""<?php
$config = [
    'admin' => ['core:AdminPassword'],
    'default-sp' => ['saml:SP', 'entityID' => '{ENTITY}', 'privatekey' => 'sp.key', 'certificate' => 'sp.crt',
        'saml.SOAPClient.proxyhost' => 'host.docker.internal', 'saml.SOAPClient.proxyport' => 8082],
];
""")
open(os.path.join(D, 'metadata', 'saml20-idp-remote.php'), 'w').write(f"""<?php
$metadata['{A}'] = [
    'entityid' => '{A}',
    'SingleSignOnService' => [['Binding' => 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect', 'Location' => '{A}/protocol/saml']],
    'ArtifactResolutionService' => [['Binding' => '{SOAP}', 'Location' => '{A}/protocol/saml/resolve', 'index' => 0]],
    'certData' => '{cert_a}',
];
$metadata['{B}'] = [
    'entityid' => '{B}',
    'SingleSignOnService' => [['Binding' => 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect', 'Location' => 'http://localhost:8703/sso']],
    'ArtifactResolutionService' => [['Binding' => '{SOAP}', 'Location' => 'https://localhost:8704/ars', 'index' => 0]],
    'certData' => '{cert_b}',
];
""")
# SP key and certificate (test values, generated per tree): the SP signs its ArtifactResolve (SAML Bindings 3.6.5)
os.makedirs(os.path.join(D, 'cert'), exist_ok=True)
if not os.path.exists(os.path.join(D, 'cert', 'sp.key')):
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '365', '-subj', '/CN=' + ENTITY,
                    '-keyout', os.path.join(D, 'cert', 'sp.key'), '-out', os.path.join(D, 'cert', 'sp.crt')], check=True, capture_output=True)
if KIND == 'ssp':   # the SP of the release starts the login; Keycloak answers with an artifact (client: force artifact binding)
    open(os.path.join(D, 'public', 'login.php'), 'w').write("""<?php
require_once __DIR__ . '/../src/_autoload.php';
$as = new \\SimpleSAML\\Auth\\Simple('default-sp');
$as->requireAuth(['ReturnTo' => 'http://localhost:5080/app.php', 'saml:idp' => '%s']);
header('Location: /app.php');
""" % A)
else:               # an AuthnRequest over HTTP-Redirect whose AssertionConsumerServiceURL is the artifact ACS page
    open(os.path.join(D, 'public', 'login.php'), 'w').write("""<?php
$id = '_' . bin2hex(random_bytes(16));
$xml = '<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="' . $id
     . '" Version="2.0" IssueInstant="' . gmdate('Y-m-d\\TH:i:s\\Z') . '" Destination="%s/protocol/saml" AssertionConsumerServiceURL="%s" ProtocolBinding="%s">'
     . '<saml:Issuer>%s</saml:Issuer></samlp:AuthnRequest>';
header('Location: %s/protocol/saml?' . http_build_query(['SAMLRequest' => base64_encode(gzdeflate($xml)), 'RelayState' => 'app']));
""" % (A, ACS, ART, ENTITY, A))
if KIND == 'ssp':
    app = """$as = new \\SimpleSAML\\Auth\\Simple('default-sp');
if (!$as->isAuthenticated()) { http_response_code(401); echo 'not logged in'; exit; }
$n = $as->getAuthData('saml:sp:NameID');
$user = is_object($n) ? (method_exists($n, 'getContent') ? $n->getContent() : $n->getValue()) : '?'; $idp = (string) $as->getAuthData('saml:sp:IdP');"""
else:
    app = """$s = \\SimpleSAML\\Session::getSessionFromRequest(); $d = $s->getData('msc', 'login');
if (!$d) { http_response_code(401); echo 'not logged in'; exit; }
$user = $d['user']; $idp = $d['idp'];"""
    open(os.path.join(D, 'public', 'artifact-acs.php'), 'w').write("""<?php
require_once __DIR__ . '/../src/_autoload.php';
use SimpleSAML\\SAML2\\Binding\\HTTPArtifact;
use SimpleSAML\\SAML2\\XML\\samlp\\Response;
// the container that simplesamlphp/saml2 v6 requires of its user (logger, clock, temporary files)
\\SimpleSAML\\SAML2\\Compat\\ContainerSingleton::setContainer(new class extends \\SimpleSAML\\SAML2\\Compat\\AbstractContainer {
    public function getLogger(): \\Psr\\Log\\LoggerInterface { return new \\Psr\\Log\\NullLogger(); }
    public function debugMessage($message, string $type): void { error_log('saml2 ' . $type . ': ' . (is_string($message) ? $message : (($message instanceof \\DOMElement) ? $message->ownerDocument->saveXML($message) : ''))); }
    public function getPOSTRedirectURL(string $url, array $data = []): string { return $url; }
    public function getTempDir(): string { return sys_get_temp_dir(); }
    public function writeFile(string $filename, string $data, ?int $mode = null): void { file_put_contents($filename, $data); chmod($filename, $mode ?? 0600); }
    public function setBlacklistedAlgorithms(?array $algos): void { $this->blacklistedEncryptionAlgorithms = $algos ?? []; }
    public function getClock(): \\Psr\\Clock\\ClockInterface { return new class implements \\Psr\\Clock\\ClockInterface { public function now(): \\DateTimeImmutable { return new \\DateTimeImmutable('now', new \\DateTimeZone('UTC')); } }; }
});
try {
    $b = new HTTPArtifact();
    $sp = \\SimpleSAML\\Configuration::getConfig('authsources.php')->getArray('default-sp');
    $b->setSPMetadata(\\SimpleSAML\\Configuration::loadFromArray(['entityid' => $sp['entityID']] + $sp, 'default-sp'));
    $m = $b->receive(\\GuzzleHttp\\Psr7\\ServerRequest::fromGlobals());   // verified by the binding (6.2.2 and later)
    if (!($m instanceof Response) || !$m->isSuccess()) throw new Exception('not a successful Response');
    $a = $m->getAssertions()[0] ?? null;
    if ($a === null) throw new Exception('no Assertion');
    $n = $a->getSubject()?->getIdentifier();
    $s = \\SimpleSAML\\Session::getSessionFromRequest();
    $s->setData('msc', 'login', ['user' => $n?->getContent(), 'idp' => $m->getIssuer()?->getContent()], \\SimpleSAML\\Session::DATA_TIMEOUT_SESSION_END);
    $s->save();
    header('Location: /app.php');
} catch (\\Throwable $e) {
    http_response_code(400); echo 'Artifact login rejected: ' . htmlspecialchars($e->getMessage());
}
""")
open(os.path.join(D, 'public', 'app.php'), 'w').write("""<?php
require_once __DIR__ . '/../src/_autoload.php';
""" + app + """
echo 'Login completed. Logged in as ' . htmlspecialchars((string) $user) . ' via ' . htmlspecialchars((string) $idp);
""")
print('configured', D, KIND)
