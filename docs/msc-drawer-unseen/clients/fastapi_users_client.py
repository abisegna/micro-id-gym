"""OIDC Client built on fastapi-users, used unchanged in 15.0.1 (affected by GHSA-5j53-63w8-8625) and 15.0.2 (fixed).
The library's OAuth router serves /authorize (it builds the state and the authorization URL) and /callback (it
exchanges the code and checks the state); this file only supplies the user database, the authentication backend and
/login, which calls the library's /authorize and redirects the browser to the URL it returns, passing on its cookies.
The CSRF cookie of 15.0.2 is not marked Secure, since the local deployment uses http (a configuration of the library).
"""
import os, uuid
import httpx
from fastapi import Depends, FastAPI, Request
from fastapi.responses import RedirectResponse
from fastapi_users import BaseUserManager, FastAPIUsers, UUIDIDMixin
from fastapi_users.authentication import AuthenticationBackend, BearerTransport, JWTStrategy
from fastapi_users.db import SQLAlchemyBaseOAuthAccountTableUUID, SQLAlchemyBaseUserTableUUID, SQLAlchemyUserDatabase
from httpx_oauth.clients.openid import OpenID
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, relationship
import inspect

SECRET = os.urandom(16).hex()


class Base(DeclarativeBase):
    pass


class OAuthAccount(SQLAlchemyBaseOAuthAccountTableUUID, Base):
    pass


class User(SQLAlchemyBaseUserTableUUID, Base):
    oauth_accounts: Mapped[list[OAuthAccount]] = relationship("OAuthAccount", lazy="joined")


engine = create_async_engine("sqlite+aiosqlite:///" + os.environ.get("DB", "/tmp/fu.db"))
sessions = async_sessionmaker(engine, expire_on_commit=False)


async def get_db():
    async with sessions() as s:
        yield SQLAlchemyUserDatabase(s, User, OAuthAccount)


class UserManager(UUIDIDMixin, BaseUserManager[User, uuid.UUID]):
    reset_password_token_secret = SECRET
    verification_token_secret = SECRET


async def get_user_manager(db=Depends(get_db)):
    yield UserManager(db)


backend = AuthenticationBackend(name="jwt", transport=BearerTransport(tokenUrl="auth/login"),
                                get_strategy=lambda: JWTStrategy(secret=SECRET, lifetime_seconds=3600))
fau = FastAPIUsers[User, uuid.UUID](get_user_manager, [backend])
client = OpenID(os.environ["CLIENT_ID"], os.environ["CLIENT_SECRET"], os.environ["OIDC_DISCOVERY"], name="kc")
REDIRECT = os.environ.get("REDIRECT_URI", "http://localhost:5050/callback")
# the library's router factory; 15.0.2 takes the options of its CSRF cookie, 15.0.1 has none
from fastapi_users.router.oauth import get_oauth_router
kw = {"csrf_token_cookie_secure": False} if "csrf_token_cookie_secure" in inspect.signature(get_oauth_router).parameters else {}
router = get_oauth_router(client, backend, get_user_manager, SECRET, redirect_url=REDIRECT, **kw)

app = FastAPI()
app.include_router(router)

if os.environ.get("MSC_SHOW_USER"):
    # for the related-tool runs only (MoScan and PrOfESSOS need a page that names the account, PrOfESSOS at a fixed URL):
    # /me is the profile request a frontend makes with the bearer token; /app is the page a frontend shows after the
    # callback: the callback's token is kept in a cookie and the browser is sent to /app
    import json as _json
    from fastapi.responses import PlainTextResponse
    from starlette.middleware.base import BaseHTTPMiddleware

    @app.get("/me")
    async def me(user=Depends(fau.current_user(active=True))):
        return {"email": user.email}

    @app.get("/app")
    async def app_page(request: Request):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost:5050", trust_env=False) as c:
            r = await c.get("/me", headers={"Authorization": "Bearer " + request.cookies.get("app_token", "")})
        return PlainTextResponse("Logged in as " + r.json()["email"] if r.status_code == 200 else "Not logged in.")

    async def to_app(request, call_next):
        resp = await call_next(request)
        if request.url.path == "/callback" and resp.status_code == 200:
            body = b"".join([b async for b in resp.body_iterator])
            out = RedirectResponse("/app", status_code=302)
            out.set_cookie("app_token", _json.loads(body)["access_token"])
            return out
        return resp
    app.add_middleware(BaseHTTPMiddleware, dispatch=to_app)


@app.on_event("startup")
async def init():
    async with engine.begin() as c:
        await c.run_sync(Base.metadata.drop_all)
        await c.run_sync(Base.metadata.create_all)


@app.get("/")
async def index():
    return {"app": "fastapi-users Client", "login": "/login"}


@app.get("/login")
async def login(request: Request):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost:5050", trust_env=False) as c:
        r = await c.get("/authorize")
    out = RedirectResponse(r.json()["authorization_url"], status_code=302)
    for k, v in r.headers.multi_items():
        if k.lower() == "set-cookie":
            out.headers.append("set-cookie", v)
    return out
