<?php
// Resource server built on auth0/auth0-php (strategy "api"): the bearer token is validated by the SDK only
// (Auth0::getBearerToken, which validates the token as an access token). No check is added by this file.
require '/app/vendor/autoload.php';

use Auth0\SDK\Auth0;

header('Content-Type: application/json');
if ('/api/private' !== parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH)) { http_response_code(404); echo '{}'; exit; }

$auth0 = new Auth0([
    'strategy' => 'api',
    'domain' => getenv('AUTH0_DOMAIN'),
    'clientId' => getenv('AUTH0_CLIENT_ID'),
    'audience' => [getenv('AUTH0_AUDIENCE')],
    'tokenJwksUri' => getenv('AUTH0_TOKEN_JWKS_URI'),
]);

$token = $auth0->getBearerToken(server: ['HTTP_AUTHORIZATION']);
if (null === $token) {
    http_response_code(401);
    header('WWW-Authenticate: Bearer error="invalid_token"');
    echo json_encode(['error' => 'invalid_token']);
    exit;
}
echo json_encode(['resource' => 'private', 'sub' => $token->getSubject(), 'sdk' => Auth0::VERSION]);
