"""For the OIDF Suite runs only: the Starlette Client of the screening (../../msc-drawer-unseen/clients/
authlib_starlette_client.py, imported unchanged: same OAuth registry, cache, /login) with a callback that, after the
library has accepted the login (authorize_access_token: state lookup, token request, ID Token validation), calls the
UserInfo Endpoint. The suite judges a Client by that call (a negative module passes if the Client does not make it), and
the library makes no UserInfo call of its own when it gets an ID Token; the same addition was made for the known-CVE
Authlib Client (../../msc-drawer-third-party-oidf/clients/authlib_userinfo_client.py)."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'msc-drawer-unseen', 'clients'))
import authlib_starlette_client as c
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route


async def cb(request):
    try:
        token = await c.oauth.kc.authorize_access_token(request)
    except Exception as e:
        return PlainTextResponse(f'Callback rejected by the library ({type(e).__name__}: {str(e)[:200]}).', status_code=400)
    ui = await c.oauth.kc.userinfo(token=token)
    return PlainTextResponse(f"Login completed (UserInfo sub {ui.get('sub')}).")

app = Starlette(routes=[Route('/', c.index), Route('/login', c.login), Route('/cb', cb)], middleware=c.app.user_middleware)
