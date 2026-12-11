"""For the MoScan and PrOfESSOS runs only: the fastapi-sso Client of the known-CVE harness
(../../msc-drawer-known-cves/clients/fastapi_sso_client.py: same provider, scope, state handling, /login), with a
page that names the logged-in account, as MSC_SHOW_USER does for the screening Clients: the userinfo response is
mapped to the library's OpenID object (the file itself maps none), and a completed login redirects to /app, which shows
it. The library's callback processing (verify_and_process) is unchanged."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'msc-drawer-known-cves', 'clients'))
import fastapi_sso_client as c
from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse, RedirectResponse
from fastapi_sso.sso.base import OpenID
from fastapi_sso.sso.generic import create_provider


def conv(r, session=None):
    return OpenID(id=r.get('sub'), email=r.get('email'), display_name=r.get('preferred_username'), first_name=r.get('name'))

c.Provider = create_provider(name="oidc", default_scope=["openid", "profile"], discovery_document=c.DISCOVERY, response_convertor=conv)
c.Provider.requires_state = True
app = FastAPI()
app.get("/")(c.index)
app.get("/login")(c.login)


@app.get("/cb")
async def cb(request: Request):
    try:
        async with c.sso() as s:
            user = await s.verify_and_process(request)
    except Exception as e:
        return PlainTextResponse(f"Callback rejected by the library ({type(e).__name__}).", status_code=400)
    r = RedirectResponse('/app', status_code=302)
    r.set_cookie('who', f"{user.display_name} {user.email} {user.first_name}".replace(' ', '_'))
    return r


@app.get("/app")
async def app_page(request: Request):
    who = request.cookies.get('who')
    return PlainTextResponse('Logged in as ' + who.replace('_', ' ') if who else 'Not logged in.')
