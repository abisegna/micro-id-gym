<?php
// Minimal Yii 2 web entry point for the measurement (basic-template layout, configuration inline).
// PHP 8.5 in the runtime image: hide E_DEPRECATED so that Yii's error handler does not turn
// deprecation notices of older dependencies into exceptions.
error_reporting(E_ALL & ~E_DEPRECATED);
defined('YII_DEBUG') or define('YII_DEBUG', true);
defined('YII_ENV') or define('YII_ENV', 'dev');

require __DIR__ . '/../vendor/autoload.php';
require __DIR__ . '/../vendor/yiisoft/yii2/Yii.php';

$config = [
    'id' => 'msc-yii2-authclient',
    'basePath' => dirname(__DIR__),
    'runtimePath' => sys_get_temp_dir() . '/yii-runtime',
    'controllerNamespace' => 'app\controllers',
    'aliases' => ['@bower' => '@vendor/bower-asset', '@npm' => '@vendor/npm-asset'],
    'components' => [
        'request' => ['cookieValidationKey' => getenv('COOKIE_VALIDATION_KEY')],
        'cache' => ['class' => 'yii\caching\FileCache'],   // as in yii2-app-basic; OpenIdConnect caches discovery in 'cache'
        'urlManager' => [
            'enablePrettyUrl' => true,
            'showScriptName' => false,
            'hostInfo' => getenv('BASE_URL'),
        ],
        'user' => [
            'identityClass' => 'app\models\Identity',
            'enableAutoLogin' => false,
            'loginUrl' => ['/site/auth', 'authclient' => 'keycloak'],
        ],
        // configuration as in the library docs (docs/guide/installation.md and the OpenIdConnect class docblock)
        'authClientCollection' => [
            'class' => 'yii\authclient\Collection',
            'clients' => [
                'keycloak' => [
                    'class' => 'yii\authclient\OpenIdConnect',
                    'issuerUrl' => getenv('OIDC_ISSUER'),
                    'clientId' => getenv('OIDC_CLIENT_ID'),
                    'clientSecret' => getenv('OIDC_CLIENT_SECRET'),
                    'scope' => 'openid email profile',
                    'name' => 'keycloak',
                    'title' => 'Keycloak',
                ],
            ],
        ],
    ],
];

(new yii\web\Application($config))->run();
