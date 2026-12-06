"""OIDC Client built on fastapi-sso, used unchanged in two versions: 0.18.0, in which the callback handler does not
compare the returned state with the one issued at login (CVE-2025-14546, GHSA-hp6r-r9vc-q8wx), and 0.19.0, in which it
does. The same file runs on both; only the installed library differs. The library builds the authorization request
(with state, requires_state=True), sends the token request with HTTP Basic authentication, and, in 0.19.0, checks the
state cookie against the callback. This file only routes /login and /cb to it.

Endpoints and credentials come from the environment, set by the harness from the local Keycloak. The token request
goes through the proxy named by HTTP_PROXY (httpx honors it)."""
import os
from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse, PlainTextResponse
from fastapi_sso.sso.generic import create_provider

DISCOVERY = {
    "authorization_endpoint": os.environ["AUTH_URL"],
    "token_endpoint": os.environ["TOKEN_URL"],
    "userinfo_endpoint": os.environ["USERINFO_URL"],
}
REDIRECT_URI = os.environ.get("REDIRECT_URI", "http://localhost:5050/cb")
Provider = create_provider(name="oidc", default_scope=["openid", "profile"], discovery_document=DISCOVERY)
Provider.requires_state = True        # the library generates and sends state; 0.19.0 also checks it at the callback


def sso():
    return Provider(client_id=os.environ["CLIENT_ID"], client_secret=os.environ["CLIENT_SECRET"],
                    redirect_uri=REDIRECT_URI, allow_insecure_http=True)


app = FastAPI()


@app.get("/")
async def index():
    return PlainTextResponse("fastapi-sso Client. /login to start.")


@app.get("/login")
async def login():
    async with sso() as s:
        return await s.get_login_redirect(redirect_uri=REDIRECT_URI)


@app.get("/cb")
async def cb(request: Request):
    try:
        async with sso() as s:
            user = await s.verify_and_process(request)
    except Exception as e:                        # the library refused the callback or the token request failed
        return PlainTextResponse(f"Callback rejected by the library ({type(e).__name__}).", status_code=400)
    return PlainTextResponse(f"Login completed (user={getattr(user, 'id', None) or 'ok'}).")
