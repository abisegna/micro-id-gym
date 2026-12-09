# OIDC Client built on requests-oauth2client 1.8.0, following README.md at tag v1.8.0 ("Authorization Code Grant",
# "Initializing an OAuth2Client from a discovery document", "Token and Authorization Requests serialization").
# The library generates state, nonce and the PKCE code_verifier, checks state (and iss) in validate_callback(),
# sends the token request and validates the ID Token (nonce included); this file only routes /login, /callback and
# /profile and keeps the serialized AuthorizationRequest in the Flask session between the two requests.
import os

from flask import Flask, redirect, request, session
from requests_oauth2client import AuthorizationRequestSerializer, OAuth2Client

app = Flask(__name__)
app.secret_key = os.environ["SESSION_SECRET"]

oauth2client = OAuth2Client.from_discovery_endpoint(
    issuer="http://localhost:8080/realms/msc-study",
    client_id="msc-m-requests-oauth2client",
    client_secret=os.environ["CLIENT_SECRET"],
    redirect_uri="http://localhost:4130/callback",
    testing=True,  # the IdP is plain HTTP on localhost: skips the https-only checks on the issuer and endpoint URLs
)
ar_serializer = AuthorizationRequestSerializer()


@app.route("/")
def index():
    return '<p>requests-oauth2client Client. <a href="/login">Log in</a></p>'


@app.route("/login")
def login():
    az_request = oauth2client.authorization_request(scope="openid email profile")
    session["az_request"] = ar_serializer.dumps(az_request).decode()
    return redirect(az_request.uri)


@app.route("/callback")
def callback():
    az_request = ar_serializer.loads(session.pop("az_request").encode())
    az_response = az_request.validate_callback(request.url)
    token = oauth2client.authorization_code(az_response)
    session["email"] = oauth2client.userinfo(token).get("email")
    return redirect("/profile")


@app.route("/profile")
def profile():
    if "email" not in session:
        return "<p>Not logged in.</p>", 401
    return f"<p>Logged in as {session['email']}</p>"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=4130)
