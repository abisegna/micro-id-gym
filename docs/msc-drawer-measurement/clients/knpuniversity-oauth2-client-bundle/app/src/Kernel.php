<?php
namespace App;

use App\Controller\KeycloakController;
use KnpU\OAuth2ClientBundle\KnpUOAuth2ClientBundle;
use League\OAuth2\Client\Provider\GenericProvider;
use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Kernel as BaseKernel;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;

class Kernel extends BaseKernel
{
    use MicroKernelTrait;

    public function registerBundles(): iterable
    {
        return [new FrameworkBundle(), new KnpUOAuth2ClientBundle()];
    }

    protected function configureContainer(ContainerConfigurator $container): void
    {
        $container->extension('framework', [
            'secret' => '%env(APP_SECRET)%',
            'http_method_override' => false,
            'handle_all_throwables' => true,
            'session' => ['handler_id' => null, 'cookie_secure' => 'auto', 'cookie_samesite' => 'lax'],
            'router' => ['default_uri' => '%env(BASE_URL)%'],
        ]);

        // README "Configuring a Generic Provider" with league/oauth2-client's GenericProvider
        $container->extension('knpu_oauth2_client', [
            'clients' => [
                'keycloak' => [
                    'type' => 'generic',
                    'provider_class' => GenericProvider::class,
                    'client_id' => '%env(OIDC_CLIENT_ID)%',
                    'client_secret' => '%env(OIDC_CLIENT_SECRET)%',
                    'redirect_route' => 'connect_keycloak_check',
                    'redirect_params' => [],
                    'provider_options' => [
                        'urlAuthorize' => '%env(OIDC_ISSUER)%/protocol/openid-connect/auth',
                        'urlAccessToken' => '%env(OIDC_ISSUER)%/protocol/openid-connect/token',
                        'urlResourceOwnerDetails' => '%env(OIDC_ISSUER)%/protocol/openid-connect/userinfo',
                        'scopeSeparator' => ' ',
                        'responseResourceOwnerId' => 'sub',
                    ],
                ],
            ],
        ]);

        $container->services()
            ->defaults()->autowire()->autoconfigure()
            ->load('App\\Controller\\', __DIR__ . '/Controller/');
    }

    protected function configureRoutes(RoutingConfigurator $routes): void
    {
        $routes->add('home', '/')->controller([KeycloakController::class, 'home']);
        $routes->add('connect_keycloak_start', '/connect/keycloak')->controller([KeycloakController::class, 'connectAction']);
        $routes->add('connect_keycloak_check', '/connect/keycloak/check')->controller([KeycloakController::class, 'connectCheckAction']);
        $routes->add('me', '/me')->controller([KeycloakController::class, 'me']);
    }

    public function getCacheDir(): string
    {
        return sys_get_temp_dir() . '/sf-cache/' . $this->environment;
    }

    public function getLogDir(): string
    {
        return sys_get_temp_dir() . '/sf-log';
    }
}
