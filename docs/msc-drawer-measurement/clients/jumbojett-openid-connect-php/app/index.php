<?php
// Routing for the measurement: /login and /callback both call authenticate(), as in the
// library's README "Example 1: Basic Client"; /me is the page after login.
require __DIR__ . '/vendor/autoload.php';

use Jumbojett\OpenIDConnectClient;

$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$base = getenv('BASE_URL');

function client(string $base): OpenIDConnectClient {
    $oidc = new OpenIDConnectClient(getenv('OIDC_ISSUER'), getenv('OIDC_CLIENT_ID'), getenv('OIDC_CLIENT_SECRET'));
    $oidc->setRedirectURL($base . '/callback');
    $oidc->addScope(['email', 'profile']);
    return $oidc;
}

if ($path === '/login' || $path === '/callback') {
    $oidc = client($base);
    try {
        $oidc->authenticate();   // no code: redirects to the IdP and exits; with code: token request + checks
    } catch (Exception $e) {
        http_response_code(401);
        header('Content-Type: text/plain');
        echo 'login failed: ' . $e->getMessage();
        exit;
    }
    if (session_status() === PHP_SESSION_NONE) { session_start(); }
    $_SESSION['user'] = $oidc->getVerifiedClaims('preferred_username');
    $_SESSION['email'] = $oidc->requestUserInfo('email');
    header('Location: ' . $base . '/me');
    exit;
}

if ($path === '/me') {
    if (session_status() === PHP_SESSION_NONE) { session_start(); }
    header('Content-Type: text/plain');
    if (empty($_SESSION['user'])) { http_response_code(401); echo 'not logged in'; exit; }
    echo 'LOGGED-IN as ' . $_SESSION['user'] . ' <' . $_SESSION['email'] . '>';
    exit;
}

if ($path === '/') {
    header('Content-Type: text/html');
    echo '<a href="/login">Log in</a>';
    exit;
}

http_response_code(404);
echo 'not found';
