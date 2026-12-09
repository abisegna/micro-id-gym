<?php
namespace App;

use App\Controller\PageController;
use HWI\Bundle\OAuthBundle\HWIOAuthBundle;
use HWI\Bundle\OAuthBundle\OAuth\ResourceOwner\OAuth2ResourceOwner;
use HWI\Bundle\OAuthBundle\OAuth\Response\PathUserResponse;
use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Bundle\SecurityBundle\SecurityBundle;
use Symfony\Bundle\TwigBundle\TwigBundle;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Kernel as BaseKernel;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;

class Kernel extends BaseKernel
{
    use MicroKernelTrait;

    public function registerBundles(): iterable
    {
        // docs/1-setting_up_the_bundle.md, "B) Enable the bundle"
        return [new FrameworkBundle(), new SecurityBundle(), new TwigBundle(), new HWIOAuthBundle()];
    }

    protected function configureContainer(ContainerConfigurator $container): void
    {
        $container->extension('framework', [
            'secret' => '%env(APP_SECRET)%',
            'http_method_override' => false,
            'handle_all_throwables' => true,
            'session' => ['handler_id' => null, 'cookie_secure' => 'auto', 'cookie_samesite' => 'lax'],
            'router' => ['default_uri' => '%env(BASE_URL)%'],
            'http_client' => true,
        ]);
        $container->extension('twig', []);

        // docs/resource_owners/others.md (generic OAuth2 resource owner); options.csrf left at its default
        $container->extension('hwi_oauth', [
            'resource_owners' => [
                'keycloak' => [
                    'type' => 'oauth2',
                    'class' => OAuth2ResourceOwner::class,
                    'client_id' => '%env(OIDC_CLIENT_ID)%',
                    'client_secret' => '%env(OIDC_CLIENT_SECRET)%',
                    'authorization_url' => 'http://localhost:8080/realms/msc-study/protocol/openid-connect/auth',
                    'access_token_url' => 'http://localhost:8080/realms/msc-study/protocol/openid-connect/token',
                    'infos_url' => 'http://localhost:8080/realms/msc-study/protocol/openid-connect/userinfo',
                    'scope' => 'openid email profile',
                    'user_response_class' => PathUserResponse::class,
                    'paths' => [
                        'identifier' => 'sub',
                        'nickname' => 'preferred_username',
                        'realname' => 'name',
                        'email' => 'email',
                    ],
                ],
            ],
        ]);

        // docs/3-configuring_the_security_layer.md, with the shipped non-persisting OAuthUserProvider
        $container->extension('security', [
            'providers' => ['hwi' => ['id' => 'hwi_oauth.user.provider']],
            'firewalls' => [
                'main' => [
                    'pattern' => '^/',
                    'provider' => 'hwi',
                    'oauth' => [
                        'resource_owners' => ['keycloak' => '/login/check-keycloak'],
                        'login_path' => '/login',
                        'use_forward' => false,
                        'failure_path' => '/login',
                        'oauth_user_provider' => ['service' => 'hwi_oauth.user.provider'],
                    ],
                ],
            ],
            'access_control' => [
                ['path' => '^/login', 'roles' => 'PUBLIC_ACCESS'],
                ['path' => '^/connect', 'roles' => 'PUBLIC_ACCESS'],
                ['path' => '^/me', 'roles' => 'ROLE_USER'],
            ],
        ]);

        $container->services()
            ->defaults()->autowire()->autoconfigure()
            ->load('App\\Controller\\', __DIR__ . '/Controller/');
    }

    protected function configureRoutes(RoutingConfigurator $routes): void
    {
        // docs/1-setting_up_the_bundle.md, "C) Import the routing" (imported before the app routes)
        $routes->import('@HWIOAuthBundle/Resources/config/routing/redirect.php')->prefix('/connect');
        $routes->import('@HWIOAuthBundle/Resources/config/routing/connect.php')->prefix('/connect');
        $routes->import('@HWIOAuthBundle/Resources/config/routing/login.php')->prefix('/login');
        // check path of the firewall (docs/3-configuring_the_security_layer.md)
        $routes->add('keycloak_login', '/login/check-keycloak');
        $routes->add('home', '/')->controller([PageController::class, 'home']);
        $routes->add('me', '/me')->controller([PageController::class, 'me']);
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
