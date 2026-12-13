<?php
// Minimal SAML 2.0 SP on simplesamlphp/saml2 3.1.x, receiving the Response through the HTTP-Redirect binding, the
// path the vendor advisory SSPSA 201802-01 / CVE-2018-7644 names (SAML2\HTTPRedirect::validateSignature). The SP
// authenticates the message with the detached query signature only: Binding::getBinding(HTTP-Redirect)->receive(),
// then Message::validate($rsaKey) with the IdP RSA public key. On the affected release a hmac-sha1 SigAlg makes
// castKey() cast the RSA public key to an HMAC secret and the boolean return of verifySignature() passes; the fixed
// release rejects hmac-sha1 with "Unsupported signing algorithm.". No hardcoded secrets; the IdP cert comes from env.
error_reporting(E_ERROR | E_PARSE);
session_name('SPSESS'); session_start();
require '/sp/vendor/autoload.php';
use SAML2\Binding;
use SAML2\Constants;
use RobRichards\XMLSecLibs\XMLSecurityKey;
use SAML2\Compat\ContainerSingleton;
use SAML2\Compat\MockContainer;
ContainerSingleton::setContainer(new MockContainer());

$idpCert = getenv('IDP_CERT');           // base64 DER of the IdP SAML signing certificate (no PEM headers)
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
function json_out($code,$a){ header('Content-Type: application/json'); http_response_code($code); echo json_encode($a); exit; }

if ($path === '/login') {
    // SP-initiated start: redirect the browser to the IdP SSO endpoint with an AuthnRequest (recorded as T1).
    $id='_'.bin2hex(random_bytes(16)); $_SESSION['authn_id']=$id;
    $xml='<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"'
        .' ID="'.$id.'" Version="2.0" IssueInstant="'.gmdate('Y-m-d\TH:i:s\Z').'" Destination="'.getenv('IDP_SSO').'"'
        .' AssertionConsumerServiceURL="'.getenv('ACS_URL').'"><saml:Issuer>'.getenv('SP_ENTITY').'</saml:Issuer></samlp:AuthnRequest>';
    $q=http_build_query(array('SAMLRequest'=>base64_encode(gzdeflate($xml)),'RelayState'=>'msc-rs-relay'));
    header('Location: '.getenv('IDP_SSO').'?'.$q,true,302); exit;
}

if ($path === '/acs') {
    try {
        $b = Binding::getBinding(Constants::BINDING_HTTP_REDIRECT);
        $response = $b->receive();                       // reads $_SERVER['QUERY_STRING']; registers validateSignature
        $pub = openssl_pkey_get_public("-----BEGIN CERTIFICATE-----\n".chunk_split($idpCert,64,"\n")."-----END CERTIFICATE-----\n");
        if ($pub === false) throw new Exception('bad IdP certificate');
        $key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA1, array('type'=>'public'));
        $key->loadKey(openssl_pkey_get_details($pub)['key']);
        if ($response->validate($key) !== true) throw new Exception('signature not valid');   // the vulnerable check
        $assertions = $response->getAssertions();
        if (count($assertions) < 1) throw new Exception('no Assertion');
        $nid = $assertions[0]->getNameId();
        $_SESSION['nameid'] = $nid ? trim($nid->toXML()->textContent) : '';
        $_SESSION['auth'] = true;
        header('Location: /app', true, 302); exit;
    } catch (\Throwable $e) {
        $_SESSION['auth']=false;
        json_out(401, array('authenticated'=>'False','reason'=>'exception:'.$e->getMessage()));
    }
}

if ($path === '/app') {
    if (!empty($_SESSION['auth'])) json_out(200, array('authenticated'=>'True','username'=>$_SESSION['nameid']));
    json_out(401, array('authenticated'=>'False','reason'=>'no session'));
}
json_out(200, array('ok'=>true,'path'=>$path));
