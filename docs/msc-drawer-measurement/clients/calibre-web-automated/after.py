#!/usr/bin/env python3
"""One-shot set-up of calibre-web-automated v4.0.8 for the measurement (trial 1: the first POST form of /admin/config is not the configuration form, so the form is chosen by its field).

It does through the admin web UI what the CWA OAuth guide says to do by hand: sign in as the image's default admin
(admin / admin123, README L434), open Admin > Basic Configuration (/admin/config), keep every field as the page shows
it, set Login type = "Use OAuth" and the generic OIDC fields, and save with the same request the page's JavaScript
sends (POST /admin/ajaxconfig, cps/admin.py L563-L567). Saving restarts the server (cps/admin.py L2451-L2452); the
script waits until it answers again. Standard library only.

Usage: python3 after.py http://localhost:4141 <client secret>
"""
import http.cookiejar
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

BASE = sys.argv[1].rstrip('/')
SECRET = sys.argv[2]
ISSUER = 'http://localhost:8080/realms/msc-study'
OVERRIDES = {
    'config_login_type': '2',                                   # LOGIN_OAUTH (cps/constants.py)
    'config_generic_oauth_metadata_url': ISSUER + '/.well-known/openid-configuration',
    'config_generic_oauth_client_id': 'msc-m-calibre-web-automated',
    'config_generic_oauth_client_secret': SECRET,
    'config_generic_oauth_scope': 'openid profile email',
}

jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), urllib.request.ProxyHandler({}))
opener.addheaders = [('User-Agent', 'msc-setup')]


class FormFields(HTMLParser):
    """Collects the fields of the first POST form, as a browser would submit them."""

    def __init__(self):
        super().__init__()
        self.inside = self.done = False
        self.fields, self.select, self.select_first, self.textarea = {}, None, None, None
        self.forms = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == 'form' and (a.get('method') or '').upper() == 'POST':
            self.inside = True
            self.forms.append({}); self.fields = self.forms[-1]
        if not self.inside:
            return
        name = a.get('name')
        if tag == 'input' and name:
            kind = (a.get('type') or 'text').lower()
            if kind in ('checkbox', 'radio'):
                if 'checked' in a:
                    self.fields[name] = a.get('value') or 'on'
            elif kind not in ('submit', 'button', 'file'):
                self.fields[name] = a.get('value') or ''
        elif tag == 'select' and name:
            self.select, self.select_first = name, None
        elif tag == 'option' and self.select:
            if self.select_first is None:
                self.select_first = a.get('value', '')
            if 'selected' in a:
                self.fields[self.select] = a.get('value', '')
        elif tag == 'textarea' and name:
            self.textarea = name
            self.fields[name] = ''

    def handle_data(self, data):
        if self.textarea:
            self.fields[self.textarea] += data

    def handle_endtag(self, tag):
        if tag == 'select' and self.select:
            self.fields.setdefault(self.select, self.select_first or '')
            self.select = None
        elif tag == 'textarea':
            self.textarea = None
        elif tag == 'form' and self.inside:
            self.inside, self.done = False, True


def form(path, need=None):
    """Fields of the first POST form of the page, or of the first one that has the field `need`."""
    p = FormFields()
    p.feed(opener.open(BASE + path, timeout=60).read().decode('utf-8', 'replace'))
    return next((f for f in p.forms if need is None or need in f), {})


def wait_up(tries=120):
    for _ in range(tries):
        try:
            if opener.open(BASE + '/login', timeout=5).status < 500:
                return True
        except urllib.error.HTTPError as e:
            if e.code < 500:
                return True
        except Exception:
            pass
        time.sleep(1)
    return False


if not wait_up():
    sys.exit('server not up')
login = form('/login')
login.update(username='admin', password='admin123', remember_me='on')
opener.open(urllib.request.Request(BASE + '/login', data=urllib.parse.urlencode(login).encode()), timeout=60)

fields = form('/admin/config', 'config_login_type')
if 'config_login_type' not in fields:
    sys.exit('admin login failed or /admin/config not reachable (database configuration pending?)')
fields.update(OVERRIDES)
req = urllib.request.Request(BASE + '/admin/ajaxconfig', data=urllib.parse.urlencode(fields).encode(),
                             headers={'X-CSRFToken': fields.get('csrf_token', ''), 'Referer': BASE + '/admin/config'})
try:
    print(opener.open(req, timeout=120).read().decode('utf-8', 'replace')[:500])
except Exception as e:                 # the server may drop the connection while it restarts
    print('save request ended with', repr(e))
time.sleep(3)
sys.exit(0 if wait_up() else 'server did not come back after the restart')
