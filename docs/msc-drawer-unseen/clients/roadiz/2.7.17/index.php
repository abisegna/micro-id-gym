<?php
// Minimal Client built on roadiz/openid, used unchanged in 2.7.17 (affected by GHSA-3gx8-q682-38mx) and 2.7.18
// (fixed). It wires the library's classes as the Roadiz backend does: OAuth2LinkGenerator builds the authorization
// request (/login), OpenIdAuthenticator handles the callback (/callback): state check, code exchange, ID Token
// validation, and the custom credential check of the passport (the step Symfony's CheckCredentialsListener runs).
// On success a session is opened; /app shows the user.
require __DIR__ . '/vendor/autoload.php';
use Psr\Log\NullLogger;
use RZ\Roadiz\OpenId\Authentication\OpenIdAuthenticator;
use RZ\Roadiz\OpenId\Authentication\Provider\JwtRoleStrategy;
use RZ\Roadiz\OpenId\Discovery;
use RZ\Roadiz\OpenId\OAuth2LinkGenerator;
use RZ\Roadiz\OpenId\OpenIdJwtConfigurationFactory;
use RZ\Roadiz\Random\TokenGenerator;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpClient\HttpClient;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\NativeSessionStorage;
use Symfony\Component\Routing\Generator\UrlGenerator;
use Symfony\Component\Routing\RequestContext;
use Symfony\Component\Routing\RouteCollection;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Csrf\CsrfTokenManager;
use Symfony\Component\Security\Csrf\TokenGenerator\UriSafeTokenGenerator;
use Symfony\Component\Security\Csrf\TokenStorage\SessionTokenStorage;
use Symfony\Component\Security\Http\Authenticator\Passport\Credentials\CustomCredentials;
use Symfony\Component\Security\Http\HttpUtils;

$request = Request::createFromGlobals();
$session = new Session(new NativeSessionStorage([], new \Symfony\Component\HttpFoundation\Session\Storage\Handler\NativeFileSessionHandler()));
$request->setSession($session); $session->start();
$stack = new RequestStack(); $stack->push($request);
$csrf = new CsrfTokenManager(new UriSafeTokenGenerator(), new SessionTokenStorage($stack));
$http = HttpClient::create(getenv('BACKCHANNEL_PROXY') ? ['proxy' => getenv('BACKCHANNEL_PROXY')] : []);
$discovery = new Discovery(getenv('ISSUER') . '/.well-known/openid-configuration', new ArrayAdapter(), $http, new NullLogger());
$cid = getenv('CLIENT_ID'); $secret = getenv('CLIENT_SECRET');
$roles = new class implements JwtRoleStrategy { public function supports(): bool { return false; } public function getRoles(): ?array { return null; } };
$path = $request->getPathInfo();
if ($path === '/login') {
    $gen = new OAuth2LinkGenerator($discovery, $csrf, new TokenGenerator(new NullLogger()), null, $cid, ['openid', 'email', 'profile'], false);
    $url = $gen->generate($request, 'http://localhost:5050/callback');
    $session->save(); header('Location: ' . $url, true, 302); exit;
}
if ($path === '/callback') {
    $auth = new OpenIdAuthenticator(new HttpUtils(), $discovery, $roles, new OpenIdJwtConfigurationFactory($discovery, $http, null, $cid, false),
        new UrlGenerator(new RouteCollection(), new RequestContext()), $csrf, $http, '/callback', '/app', $cid, $secret, false, false, 'email');
    try {
        if (!$auth->supports($request)) throw new Exception('callback not supported');
        $passport = $auth->authenticate($request);
        $user = $passport->getUser();
        $passport->getBadge(CustomCredentials::class)->executeCustomChecker($user);
        $session->set('user', $user->getUserIdentifier());
        $session->save(); header('Location: /app', true, 302); exit;
    } catch (Throwable $e) { $session->save(); http_response_code(401); echo 'Login rejected: ' . get_class($e) . ' ' . $e->getMessage(); exit; }
}
if ($path === '/app') {
    if (!$session->get('user')) { http_response_code(401); echo 'not logged in'; exit; }
    echo 'Login completed. Logged in as ' . htmlspecialchars($session->get('user')); exit;
}
echo 'roadiz/openid Client. /login to start.';
