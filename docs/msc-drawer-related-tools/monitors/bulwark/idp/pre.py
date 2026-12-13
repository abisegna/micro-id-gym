"""Adapter loaded before Bulwark's monitor_idp.py. The generated monitor matches the token request of Bulwark's artificial
IdP: a GET with client_id, redirect_uri, client_secret and code in the query. A standard token request (RFC 6749: POST,
parameters in the body) is given that form for the monitor; post.py restores it before it is sent to the server. The
monitor matches the request again when the response arrives, so it is given the same form again at that point."""
import urllib.parse
TOKENPATH = '/token'


def request(flow):
    r = flow.request
    if r.path.split('?')[0] == TOKENPATH and r.method == 'POST':
        flow.metadata['bulwark_adapter'] = (r.method, r.path, r.raw_content, r.headers.get('content-type'))
        r.path = TOKENPATH + '?' + r.get_text()
        r.method = 'GET'
        print('adapter: token request presented to the monitor as GET with the parameters in the query')


def response(flow):
    saved = flow.metadata.get('bulwark_adapter')
    if saved:
        flow.request.path = TOKENPATH + '?' + saved[2].decode()
        flow.request.method = 'GET'
