# Thin deployment shim: ltiauthenticator 1.3.0's get_handlers only registers the config
# handler; its own (unmodified) LTI13LoginHandler/LTI13CallbackHandler are routed here so the
# /hub/oauth_login and /hub/oauth_callback endpoints it advertises exist. The vulnerable
# jwt_verify_and_decode(..., verify=False) code is NOT touched.
from ltiauthenticator.lti13.auth import LTI13Authenticator
class ShimLTI13Authenticator(LTI13Authenticator):
    def get_handlers(self, app):
        base = super().get_handlers(app)
        return base + [
            ("/oauth_login", self.login_handler),
            ("/oauth_callback", self.callback_handler),
        ]
