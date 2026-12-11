"""For the MoScan and PrOfESSOS runs only: the Authlib (Flask) Client of the known-CVE harness
(../../msc-drawer-known-cves/clients/authlib_client.py: same registry, cache-backed state, /login), with a page that
names the logged-in account (as MSC_SHOW_USER does for the screening Clients): after the library's
authorize_access_token, the claims of the ID Token it validated are kept in the session and /app shows them."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'msc-drawer-known-cves', 'clients'))
import authlib_client as c
from flask import redirect, session

app = c.app


def cb():
    try:
        token = c.oauth.kc.authorize_access_token()
    except Exception as e:
        return f'Callback rejected by the library ({type(e).__name__}).', 400
    ui = token.get('userinfo') or {}
    session['user'] = f"{ui.get('preferred_username')} {ui.get('email')} {ui.get('name')}"
    return redirect('/app')


def app_page():
    return 'Logged in as ' + session['user'] if session.get('user') else 'Not logged in.'

app.view_functions['cb'] = cb
app.add_url_rule('/app', 'app_page', app_page)
