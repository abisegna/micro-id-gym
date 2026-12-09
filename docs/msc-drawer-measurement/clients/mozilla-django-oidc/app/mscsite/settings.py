# Minimal Django project for mozilla-django-oidc 5.0.2, following docs/installation.rst at tag 5.0.2 ("Quick start").
# Only the settings that connect the Client to the IdP and those Django needs to start are set.
import os

SECRET_KEY = os.environ["SESSION_SECRET"]
DEBUG = False
ALLOWED_HOSTS = ["localhost"]
ROOT_URLCONF = "mscsite.urls"
USE_TZ = True
DEFAULT_AUTO_FIELD = "django.db.models.AutoField"

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "mozilla_django_oidc",  # Load after auth
]
MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
]
DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": "/tmp/db.sqlite3"}}

AUTHENTICATION_BACKENDS = ("mozilla_django_oidc.auth.OIDCAuthenticationBackend",)

OIDC = "http://localhost:8080/realms/msc-study/protocol/openid-connect"
OIDC_RP_CLIENT_ID = "msc-m-mozilla-django-oidc"
OIDC_RP_CLIENT_SECRET = os.environ["CLIENT_SECRET"]
OIDC_OP_AUTHORIZATION_ENDPOINT = OIDC + "/auth"
OIDC_OP_TOKEN_ENDPOINT = OIDC + "/token"
OIDC_OP_USER_ENDPOINT = OIDC + "/userinfo"
OIDC_OP_JWKS_ENDPOINT = OIDC + "/certs"
OIDC_RP_SIGN_ALGO = "RS256"
OIDC_RP_SCOPES = "openid email profile"

LOGIN_REDIRECT_URL = "/profile/"
