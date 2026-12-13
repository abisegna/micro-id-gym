"""mitmproxy addon: the proxy in front of a third-party Client that deploys Bulwark's service-worker monitor on the
Client's origin (in Bulwark's case study the RP itself serves these files: extensions/sw_monitor/autoload.php).
  /sw.js, /extensions/sw_monitor/*   the monitor's files (SHIM_SW_DIR)
  /sw-install.html                   a page with install.js only (registers the service worker)
  SHIM_LOGIN                         the Client answers with a redirect to the IdP; the monitor expects a page with a
                                     link to the IdP (ProVerif model: pagewithlink), so the redirect is turned into
                                     such a page with the same URL. Nothing else is changed.
The Client's answers to callback requests (SHIM_CB) are logged (status only).
Environment: SHIM_CLIENT (host:port of the Client), SHIM_SW_DIR, SHIM_LOGIN, SHIM_CB, SHIM_AUTH (authorization endpoint)."""
import os
from mitmproxy import http
CLIENT, SWD, LOGIN, AUTH = (os.environ[k] for k in ('SHIM_CLIENT', 'SHIM_SW_DIR', 'SHIM_LOGIN', 'SHIM_AUTH'))


def mine(flow): return flow.request.pretty_host + ':' + str(flow.request.port) == CLIENT


def request(flow: http.HTTPFlow):
    if not mine(flow): return
    p = flow.request.path.split('?')[0]
    f = 'sw.js' if p == '/sw.js' else p[len('/extensions/sw_monitor/'):] if p.startswith('/extensions/sw_monitor/') else None
    if f and '/' not in f and os.path.exists(os.path.join(SWD, f)):
        flow.response = http.Response.make(200, open(os.path.join(SWD, f), 'rb').read(), {'Content-Type': 'text/javascript'})
        print('shim: served', p)
    elif p == '/sw-install.html':
        flow.response = http.Response.make(200, b"<html><body>monitor installation page<script src='/extensions/sw_monitor/install.js'></script></body></html>",
                                           {'Content-Type': 'text/html'})
        print('shim: served', p)


def response(flow: http.HTTPFlow):
    if mine(flow) and flow.request.path.split('?')[0] == os.environ.get('SHIM_CB'):
        print('shim: callback request reached the Client, which answered', flow.response.status_code)
    if not mine(flow) or flow.request.path.split('?')[0] != LOGIN: return
    loc = flow.response.headers.get('location', '')
    if 300 <= flow.response.status_code <= 307 and loc.startswith(AUTH + '?'):
        flow.response.status_code = 200; flow.response.reason = 'OK'
        del flow.response.headers['location']
        flow.response.headers['content-type'] = 'text/html'
        flow.response.content = ('<html><body><a id="idp-link" href="' + loc + '">Log in at the IdP</a></body></html>').encode()
        print('shim: login redirect turned into a page with the link')
