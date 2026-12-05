"""OIDC Client built on mozilla-django-oidc: its two views handle /login and /cb entirely (authorization request,
state check, token request, ID Token validation, UserInfo request). This file is the Django configuration.
By default the library sends the client credentials in the body of the token request; BASIC_AUTH=1 selects the
Authorization header, which the profile of the reference model expects."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common
import django
from django.conf import settings

settings.configure(
    DEBUG=False, SECRET_KEY=os.urandom(24).hex(), ALLOWED_HOSTS=['localhost', '127.0.0.1'], ROOT_URLCONF=__name__,
    INSTALLED_APPS=['django.contrib.auth', 'django.contrib.contenttypes', 'django.contrib.sessions', 'mozilla_django_oidc'],
    MIDDLEWARE=['django.contrib.sessions.middleware.SessionMiddleware',
                'django.contrib.auth.middleware.AuthenticationMiddleware'],
    DATABASES={'default': {'ENGINE': 'django.db.backends.sqlite3', 'NAME': os.environ.get('CLIENT_DB', ':memory:')}},
    AUTHENTICATION_BACKENDS=['mozilla_django_oidc.auth.OIDCAuthenticationBackend'],
    OIDC_RP_CLIENT_ID=common.CLIENT_ID, OIDC_RP_CLIENT_SECRET=common.SECRET, OIDC_RP_SIGN_ALGO='RS256',
    OIDC_RP_SCOPES='openid profile email',
    OIDC_OP_AUTHORIZATION_ENDPOINT=common.AUTH, OIDC_OP_TOKEN_ENDPOINT=common.TOKEN,
    OIDC_OP_USER_ENDPOINT=common.USERINFO, OIDC_OP_JWKS_ENDPOINT=common.JWKS,
    OIDC_TOKEN_USE_BASIC_AUTH=os.environ.get('BASIC_AUTH') == '1',
    LOGIN_REDIRECT_URL='/done', LOGIN_REDIRECT_URL_FAILURE='/failed',
)
django.setup()
from django.http import HttpResponse
from django.urls import path
from mozilla_django_oidc.views import OIDCAuthenticationCallbackView, OIDCAuthenticationRequestView


def done(request):
    ok = request.user.is_authenticated
    common.log('callback completed' if ok else 'callback rejected not-authenticated')
    return HttpResponse('<p>Login completed.</p>' if ok else '<p>Callback rejected by the library.</p>', status=200 if ok else 400)


def failed(request):
    common.log('callback rejected login-failure')
    return HttpResponse('<p>Callback rejected by the library (login failure).</p>', status=400)


urlpatterns = [
    path('', lambda r: HttpResponse('<p>mozilla-django-oidc Client. <a href="/login">Log in</a></p>')),
    path('login', OIDCAuthenticationRequestView.as_view(), name='oidc_authentication_init'),
    path('cb', OIDCAuthenticationCallbackView.as_view(), name='oidc_authentication_callback'),
    path('done', done), path('failed', failed),
]

if __name__ == '__main__':
    from django.core.management import call_command
    call_command('migrate', run_syncdb=True, verbosity=0)
    call_command('runserver', '127.0.0.1:5050', '--noreload', '--nothreading')
