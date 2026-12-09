# OIDC Client built on flask-oidc 2.4.0, following docs/index.rst at tag 2.4.0 ("Integration", "Example",
# "Manual client registration"). The extension registers /login and /authorize; Authlib (underneath) generates
# state and nonce, keeps them in the Flask session, checks state at /authorize, sends the token request and
# validates the ID Token. This file only configures the extension and adds / and a page that requires login.
import os

from flask import Flask, session
from flask_oidc import OpenIDConnect

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ["SESSION_SECRET"],
    OIDC_CLIENT_SECRETS={
        "web": {
            "client_id": "msc-m-flask-oidc",
            "client_secret": os.environ["CLIENT_SECRET"],
            "issuer": "http://localhost:8080/realms/msc-study",
            "redirect_uris": ["http://localhost:4144/authorize"],
        }
    },
    OIDC_SCOPES="openid email profile",
)
oidc = OpenIDConnect(app)


@app.route("/")
def index():
    if oidc.user_loggedin:
        return "Welcome %s" % session["oidc_auth_profile"].get("email")
    return 'Not logged in. <a href="/login">Log in</a>'


@app.route("/profile")
@oidc.require_login
def profile():
    return "Welcome %s" % session["oidc_auth_profile"].get("email")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=4144)
