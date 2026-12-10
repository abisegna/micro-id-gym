<?php
// SAML Service Provider built on lightsaml, used unchanged in 4.7.0 (affected by GHSA-w553-pwx6-3mg9) and 4.7.1
// (fixed). This file builds the AuthnRequest (HTTP-Redirect), and at the ACS deserializes the Response with the
// library and validates each assertion's signature with the library against the IdP certificate (configuration), then
// reads the NameID of the first assertion that the library collected and opens a session. /app shows the user.
require __DIR__ . '/vendor/autoload.php';
use LightSaml\Credential\KeyHelper;
use LightSaml\Credential\X509Certificate;
use LightSaml\Model\Assertion\Issuer;
use LightSaml\Model\Context\DeserializationContext;
use LightSaml\Model\Context\SerializationContext;
use LightSaml\Model\Protocol\AuthnRequest;
use LightSaml\Model\Protocol\Response;
use LightSaml\SamlConstants;
session_start();
$IDP_SSO = 'http://localhost:8080/realms/msc-study/protocol/saml';
$SP = getenv('SP_ENTITY'); $ACS = 'http://localhost:5060/acs';
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if ($path === '/login') {
    $id = \LightSaml\Helper::generateID();
    $req = (new AuthnRequest())->setID($id)->setIssueInstant(new DateTime())->setDestination($IDP_SSO)
        ->setAssertionConsumerServiceURL($ACS)->setProtocolBinding(SamlConstants::BINDING_SAML2_HTTP_POST)->setIssuer(new Issuer($SP));
    $ctx = new SerializationContext(); $req->serialize($ctx->getDocument(), $ctx);
    $_SESSION['req'] = $id; $rs = bin2hex(random_bytes(8)); $_SESSION['rs'] = $rs;
    $q = http_build_query(['SAMLRequest' => base64_encode(gzdeflate($ctx->getDocument()->saveXML())), 'RelayState' => $rs]);
    header('Location: ' . $IDP_SSO . '?' . $q, true, 302); exit;
}
if ($path === '/acs') {
    try {
        $ctx = new DeserializationContext(); $ctx->getDocument()->loadXML(base64_decode($_POST['SAMLResponse']));
        $resp = new Response(); $resp->deserialize($ctx->getDocument(), $ctx);
        $key = KeyHelper::createPublicKey((new X509Certificate())->loadPem(getenv('IDP_CERT_PEM')));
        $assertions = $resp->getAllAssertions();
        if (!$assertions) throw new Exception('no assertion');
        foreach ($assertions as $a) {
            $sig = $a->getSignature();
            if (!$sig || !$sig->validate($key)) throw new Exception('assertion signature not valid');
        }
        $_SESSION['user'] = $assertions[0]->getSubject()->getNameID()->getValue();
        header('Location: /app', true, 302); exit;
    } catch (Throwable $e) { http_response_code(403); echo 'Response rejected: ' . get_class($e) . ' ' . $e->getMessage(); exit; }
}
if ($path === '/app') {
    if (empty($_SESSION['user'])) { http_response_code(401); echo 'not logged in'; exit; }
    echo 'Login completed (SAML). Logged in as ' . htmlspecialchars($_SESSION['user']); exit;
}
echo 'lightsaml SP. /login to start.';
