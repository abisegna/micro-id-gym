<?php
// routes/api.php: the protected resource. The bearer token is validated by the auth0/login guard "auth0-api"
// (driver auth0.authorizer, registered by the package); no check is added here.
use Illuminate\Support\Facades\Route;

Route::get('/private', function () {
    return response()->json(['resource' => 'private', 'sub' => auth()->id(), 'sdk' => \Auth0\SDK\Auth0::VERSION,
        'wrapper' => \Auth0\Laravel\ServiceAbstract::VERSION]);
})->middleware('auth:auth0-api');
