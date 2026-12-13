"""Adapter loaded before Bulwark's monitor_idp.py (generic version of pre.py, used by idp_monitor_all.py).

The generated monitor matches the token request as a GET whose query carries client_id, redirect_uri, client_secret and
code. A standard token request is a POST whose parameters are in the body, and its client credentials may be in the
Authorization header (client_secret_basic, RFC 6749 Section 2.3.1). This adapter gives the monitor the same query, with the
credentials of the Authorization header added when the body has none; post.py restores the original request (method, path,
body, headers) before it is sent on, or after the monitor has answered it, the monitor's copy of the request is put back in
the same form for its response check. TOKENPATH is replaced per case by idp_monitor_all.py."""
import base64
import urllib.parse
TOKENPATH = '/token'


def _monitor_query(flow):
    body = flow.request.get_text()
    params = urllib.parse.parse_qsl(body, keep_blank_values=True)
    keys = {k for k, _ in params}
    auth = flow.request.headers.get('authorization', '')
    extra = []
    if auth.lower().startswith('basic '):
        cid, _, sec = base64.b64decode(auth[6:]).decode().partition(':')
        cid, sec = urllib.parse.unquote(cid), urllib.parse.unquote(sec)
        if 'client_id' not in keys: extra.append(('client_id', cid))
        if 'client_secret' not in keys: extra.append(('client_secret', sec))
    if extra:
        body = body + ('&' if body else '') + urllib.parse.urlencode(extra)
    return body


def request(flow):
    r = flow.request
    if r.path.split('?')[0] == TOKENPATH and r.method == 'POST':
        q = _monitor_query(flow)
        flow.metadata['bulwark_adapter'] = (r.method, r.path, r.raw_content, r.headers.get('content-type'))
        flow.metadata['bulwark_query'] = q
        r.path = TOKENPATH + '?' + q
        r.method = 'GET'
        print('adapter: token request presented to the monitor as GET with the parameters in the query')


def response(flow):
    saved = flow.metadata.get('bulwark_adapter')
    if saved:
        flow.request.path = TOKENPATH + '?' + flow.metadata['bulwark_query']
        flow.request.method = 'GET'
