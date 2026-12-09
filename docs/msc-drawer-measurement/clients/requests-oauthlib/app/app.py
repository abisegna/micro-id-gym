# OAuth 2.0 Client built on requests-oauthlib 2.0.0, following docs/examples/real_world_example.rst at tag v2.0.0
# (Flask web application flow). The library generates state, compares it in fetch_token() (through oauthlib) and
# sends the token request; this file only routes /login, /callback and /profile. As in the example, the state
# returned by authorization_url() is kept in the Flask session and given back to OAuth2Session at the callback.
import os

from flask import Flask, redirect, request, session, url_for
from requests_oauthlib import OAuth2Session

app = Flask(__name__)
app.secret_key = os.environ["SESSION_SECRET"]

client_id = "msc-m-requests-oauthlib"
client_secret = os.environ["CLIENT_SECRET"]
OIDC = "http://localhost:8080/realms/msc-study/protocol/openid-connect"
authorization_base_url = OIDC + "/auth"
token_url = OIDC + "/token"
userinfo_url = OIDC + "/userinfo"
redirect_uri = "http://localhost:4102/callback"
scope = ["openid", "email", "profile"]


@app.route("/")
def index():
    return '<p>requests-oauthlib Client. <a href="/login">Log in</a></p>'


@app.route("/login")
def login():
    idp = OAuth2Session(client_id, redirect_uri=redirect_uri, scope=scope)
    authorization_url, state = idp.authorization_url(authorization_base_url)
    session["oauth_state"] = state
    return redirect(authorization_url)


@app.route("/callback", methods=["GET"])
def callback():
    idp = OAuth2Session(client_id, redirect_uri=redirect_uri, state=session["oauth_state"])
    token = idp.fetch_token(token_url, client_secret=client_secret, authorization_response=request.url)
    session["oauth_token"] = token
    return redirect(url_for(".profile"))


@app.route("/profile", methods=["GET"])
def profile():
    if "oauth_token" not in session:
        return "<p>Not logged in.</p>", 401
    idp = OAuth2Session(client_id, token=session["oauth_token"])
    email = idp.get(userinfo_url).json().get("email")
    return f"<p>Logged in as {email}</p>"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=4102)
