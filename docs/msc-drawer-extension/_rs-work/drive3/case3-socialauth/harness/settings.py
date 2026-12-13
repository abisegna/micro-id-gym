import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SECRET_KEY = "msc-rs-drive3-test"
DEBUG = True
ALLOWED_HOSTS = ["*"]
SP_PORT = int(os.environ.get("SP_PORT", "9970"))
IDP_PORT = int(os.environ.get("IDP_PORT", "12650"))
IDP_ENTITY = os.environ["IDP_ENTITY"]
IDP_SSO = os.environ["IDP_SSO"]            # logical IdP SSO URL (through the proxy in the recorded flow)
IDP_CERT = os.environ["IDP_CERT"]          # IdP signing cert (PEM body, no headers)
SP_ENTITY = "http://sp.msc-rs-drive3.example/metadata"

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "social_django",
]
MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "social_django.middleware.SocialAuthExceptionMiddleware",
]
ROOT_URLCONF = "urls"
TEMPLATES = [{"BACKEND": "django.template.backends.django.DjangoTemplates",
             "APP_DIRS": True, "DIRS": [], "OPTIONS": {"context_processors": [
             "django.contrib.auth.context_processors.auth"]}}]
DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": "/tmp/db.sqlite3"}}
USE_TZ = True

AUTHENTICATION_BACKENDS = (
    "social_core.backends.saml.SAMLAuth",
    "django.contrib.auth.backends.ModelBackend",
)
LOGIN_REDIRECT_URL = "/app"
SOCIAL_AUTH_LOGIN_REDIRECT_URL = "/app"
SOCIAL_AUTH_RAISE_EXCEPTIONS = False

with open("/app/sp.crt") as f:
    SP_CERT = "".join(l for l in f.read().splitlines() if "CERTIFICATE" not in l)
with open("/app/sp.key") as f:
    SP_KEY = "".join(l for l in f.read().splitlines() if "KEY" not in l)

SOCIAL_AUTH_SAML_SP_ENTITY_ID = SP_ENTITY
SOCIAL_AUTH_SAML_SP_PUBLIC_CERT = SP_CERT
SOCIAL_AUTH_SAML_SP_PRIVATE_KEY = SP_KEY
SOCIAL_AUTH_SAML_ORG_INFO = {"en-US": {"name": "msc-rs", "displayname": "msc-rs", "url": SP_ENTITY}}
SOCIAL_AUTH_SAML_TECHNICAL_CONTACT = {"givenName": "t", "emailAddress": "t@example.test"}
SOCIAL_AUTH_SAML_SUPPORT_CONTACT = {"givenName": "s", "emailAddress": "s@example.test"}
SOCIAL_AUTH_SAML_SP_EXTRA = {
    "assertionConsumerService": {"url": "http://localhost:%d/complete/saml/" % SP_PORT},
}
SOCIAL_AUTH_SAML_SECURITY_CONFIG = {
    "wantMessagesSigned": False,
    "wantAssertionsSigned": True,
    "wantAssertionsEncrypted": False,
    "authnRequestsSigned": False,
    "wantNameIdEncrypted": False,
    "requestedAuthnContext": False,
    "rejectUnsolicitedResponsesWithInResponseTo": False,
}
SOCIAL_AUTH_SAML_ENABLED_IDPS = {
    "testidp": {
        "entity_id": IDP_ENTITY,
        "url": IDP_SSO,
        "x509cert": IDP_CERT,
        "attr_user_permanent_id": "uid",
        "attr_username": "uid",
        "attr_full_name": "uid",
    }
}
SOCIAL_AUTH_PIPELINE = (
    "social_core.pipeline.social_auth.social_details",
    "social_core.pipeline.social_auth.social_uid",
    "social_core.pipeline.social_auth.social_user",
    "social_core.pipeline.user.get_username",
    "social_core.pipeline.user.create_user",
    "social_core.pipeline.social_auth.associate_user",
    "social_core.pipeline.user.user_details",
)
