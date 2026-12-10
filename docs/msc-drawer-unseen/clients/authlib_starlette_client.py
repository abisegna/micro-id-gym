"""OIDC Client built on Authlib's Starlette integration with a cache-backed state store, used unchanged in 1.6.10
(affected by GHSA-jj8c-mmj3-mmgv) and 1.6.11 (fixed). This file supplies the cache and routes /login and /cb to the
library, which builds the authorization request, stores the state and, at the callback, looks it up before the token
request. The back-channel goes through HTTP_PROXY (httpx honours it)."""
import os
from authlib.integrations.starlette_client import OAuth
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.responses import PlainTextResponse, RedirectResponse
from starlette.routing import Route


class Cache:
    """A process-wide cache, as an application backing the state with Redis would use (the configuration of the advisory)."""
    def __init__(self): self.d = {}
    async def get(self, key): return self.d.get(key)
    async def set(self, key, value, timeout=None): self.d[key] = value
    async def delete(self, key): self.d.pop(key, None)


oauth = OAuth(cache=Cache())
oauth.register(name='kc', client_id=os.environ['CLIENT_ID'], client_secret=os.environ['CLIENT_SECRET'],
               server_metadata_url=os.environ['OIDC_DISCOVERY'], client_kwargs={'scope': 'openid profile'})
REDIRECT = os.environ.get('REDIRECT_URI', 'http://localhost:5050/cb')


async def index(request): return PlainTextResponse('Authlib Starlette Client. /login to start.')
async def login(request): return await oauth.kc.authorize_redirect(request, REDIRECT)
async def cb(request):
    try:
        token = await oauth.kc.authorize_access_token(request)
    except Exception as e:
        return PlainTextResponse(f'Callback rejected by the library ({type(e).__name__}).', status_code=400)
    if os.environ.get('MSC_SHOW_USER'):
        # for the related-tool runs only: MoScan and PrOfESSOS need a page that names the account, PrOfESSOS at a fixed URL
        ui = token.get('userinfo') or {}
        request.session['user'] = f"{ui.get('preferred_username')} {ui.get('email')} {ui.get('name')}"
        return RedirectResponse('/app', status_code=302)
    return PlainTextResponse('Login completed (ok).')
async def app_page(request):
    return PlainTextResponse('Logged in as ' + request.session['user'] if request.session.get('user') else 'Not logged in.')

app = Starlette(routes=[Route('/', index), Route('/login', login), Route('/cb', cb), Route('/app', app_page)],
                middleware=[Middleware(SessionMiddleware, secret_key=os.urandom(16).hex())])
