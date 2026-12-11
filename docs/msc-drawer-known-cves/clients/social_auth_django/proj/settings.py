"""Django settings for the social-auth OIDC Relying Party. Values that are not secret are inline; the
Client secret and the issuer come from the environment set by the harness."""
import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SECRET_KEY = os.environ.get('SECRET_KEY') or os.environ['MSC_TEST_SECRET']   # test value (docs/msc_test_env.py)
DEBUG = True
ALLOWED_HOSTS = ['*']

INSTALLED_APPS = [
    'django.contrib.contenttypes',
    'django.contrib.auth',
    'django.contrib.sessions',
    'social_django',
]
MIDDLEWARE = [
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
]
ROOT_URLCONF = 'proj.urls'
TEMPLATES = [{'BACKEND': 'django.template.backends.django.DjangoTemplates', 'DIRS': [], 'APP_DIRS': False,
             'OPTIONS': {'context_processors': []}}]
DATABASES = {'default': {'ENGINE': 'django.db.backends.sqlite3',
                         'NAME': os.environ.get('DJANGO_DB', os.path.join(BASE_DIR, 'db.sqlite3'))}}
AUTHENTICATION_BACKENDS = [
    'proj.backend.KeycloakOIDC',
    'django.contrib.auth.backends.ModelBackend',
]

# The issuer and the Client credentials are provided by the harness.
SOCIAL_AUTH_OIDC_KC_OIDC_ENDPOINT = os.environ.get('OIDC_ENDPOINT', 'http://localhost:8080/realms/msc-study')
SOCIAL_AUTH_OIDC_KC_KEY = os.environ.get('CLIENT_ID', 'msc-rp-django')
SOCIAL_AUTH_OIDC_KC_SECRET = os.environ.get('CLIENT_SECRET', '')
SOCIAL_AUTH_REDIRECT_IS_HTTPS = False
SOCIAL_AUTH_LOGIN_REDIRECT_URL = '/me/'
LOGIN_REDIRECT_URL = '/me/'
SOCIAL_AUTH_RAISE_EXCEPTIONS = False
USE_TZ = True
