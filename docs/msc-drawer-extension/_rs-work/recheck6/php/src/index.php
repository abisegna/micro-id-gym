<?php
// Minimal onelogin/php-saml Service Provider. Signature verification ON.
// Routes: /login (SP-initiated AuthnRequest), /acs (consume Response), /app (print served account as JSON).
// Deployment values come from the environment; no secrets are hardcoded.
session_name('SPSESS');
session_start();
require '/sp/vendor/autoload.php';

$idpEntity = getenv('IDP_ENTITY');
$idpSso    = getenv('IDP_SSO');
$idpCert   = getenv('IDP_CERT');       // base64 DER (no PEM headers) of the realm SAML signing cert
$spEntity  = getenv('SP_ENTITY');
$acsUrl    = getenv('ACS_URL');

$settings = array(
  'strict' => true,
  'debug'  => false,
  'sp' => array(
    'entityId' => $spEntity,
    'assertionConsumerService' => array('url' => $acsUrl,
        'binding' => 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST'),
    'NameIDFormat' => 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified',
  ),
  'idp' => array(
    'entityId' => $idpEntity,
    'singleSignOnService' => array('url' => $idpSso,
        'binding' => 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect'),
    'x509cert' => $idpCert,
  ),
  'security' => array(
    'wantMessagesSigned'   => false,
    'wantAssertionsSigned' => false,  // php-saml default; the Response signature is always checked (see CASE.md)
    'wantXMLValidation'    => true,
    'wantNameId'           => true,
    'requestedAuthnContext'=> false,
  ),
);

use OneLogin\Saml2\Auth;            // 3.x namespace (not used here, 2.x uses OneLogin_Saml2_Auth)
$authClass = class_exists('OneLogin\\Saml2\\Auth') ? 'OneLogin\\Saml2\\Auth' : 'OneLogin_Saml2_Auth';

$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
try {
  $auth = new $authClass($settings);
} catch (Exception $e) {
  header('Content-Type: application/json'); http_response_code(500);
  echo json_encode(array('error' => 'settings: '.$e->getMessage())); exit;
}

if ($path === '/login') {
  $auth->login($acsUrl);                 // 302 to the IdP with the AuthnRequest, RelayState = ACS URL
  exit;
}
if ($path === '/acs') {
  $ok = false;
  try {
    $auth->processResponse();
    $errors = $auth->getErrors();
    if (empty($errors) && $auth->isAuthenticated()) {
      $_SESSION['nameid'] = $auth->getNameId();
      $_SESSION['auth'] = true;
      $ok = true;
    } else {
      $_SESSION['auth'] = false;
      $_SESSION['reason'] = implode(',', $errors) . '|' . $auth->getLastErrorReason();
    }
  } catch (Exception $e) {
    $_SESSION['auth'] = false;
    $_SESSION['reason'] = 'exception:'.$e->getMessage();
  }
  if ($ok) {
    header('Location: /app', true, 302);            // accepted: the browser goes on to the protected page
  } else {
    // rejected: no redirect to the protected page (a browser does not reach AppAccess)
    header('Content-Type: application/json'); http_response_code(401);
    echo json_encode(array('authenticated' => 'False', 'reason' => $_SESSION['reason']));
  }
  exit;
}
if ($path === '/app') {
  header('Content-Type: application/json');
  if (!empty($_SESSION['auth'])) {
    echo json_encode(array('authenticated' => 'True', 'username' => $_SESSION['nameid']));
  } else {
    http_response_code(401);
    echo json_encode(array('authenticated' => 'False', 'reason' => isset($_SESSION['reason'])?$_SESSION['reason']:'no session'));
  }
  exit;
}
header('Content-Type: application/json'); echo json_encode(array('ok' => true, 'path' => $path));
