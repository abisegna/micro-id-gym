<?php
namespace app\controllers;

use Yii;
use yii\web\Controller;
use app\models\Identity;

class SiteController extends Controller
{
    public $enableCsrfValidation = false;

    public function actions()
    {
        // AuthAction as in docs/guide/quick-start.md: /site/auth?authclient=keycloak starts the login
        // and is also the redirect URI (the library builds it from the current route + authclient).
        return [
            'auth' => [
                'class' => 'yii\authclient\AuthAction',
                'successCallback' => [$this, 'onAuthSuccess'],
            ],
        ];
    }

    public function onAuthSuccess($client)
    {
        $attributes = $client->getUserAttributes();
        $username = $attributes['preferred_username'] ?? $attributes['sub'];
        Yii::$app->session->set('email', $attributes['email'] ?? '');
        Yii::$app->user->login(new Identity($username));
        return $this->redirect(['/site/me']);
    }

    public function actionIndex()
    {
        Yii::$app->response->format = \yii\web\Response::FORMAT_HTML;
        return '<a href="/site/auth?authclient=keycloak">Log in with Keycloak</a>';
    }

    public function actionMe()
    {
        Yii::$app->response->format = \yii\web\Response::FORMAT_RAW;
        Yii::$app->response->headers->set('Content-Type', 'text/plain');
        if (Yii::$app->user->isGuest) {
            Yii::$app->response->statusCode = 401;
            return 'not logged in';
        }
        return 'LOGGED-IN as ' . Yii::$app->user->id . ' <' . Yii::$app->session->get('email') . '>';
    }
}
