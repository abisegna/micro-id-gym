"""The only project code that touches the protocol: it names the IdP. All OpenID Connect handling,
including the nonce validation that CVE-2026-115910 concerns, is in the unmodified social-auth-core
library (social_core.backends.open_id_connect)."""
from social_core.backends.open_id_connect import OpenIdConnectAuth


class KeycloakOIDC(OpenIdConnectAuth):
    name = 'oidc-kc'
