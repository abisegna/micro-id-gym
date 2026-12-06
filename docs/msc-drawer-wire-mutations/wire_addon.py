"""mitmproxy addon that applies one mutation operator to the messages on the wire (environment variable MUT).

mitmdump listens on two ports. On 9092 it is the proxy of the Client, in front of the Client listener of MSC Logger:
a token request (T4) changed here is the request that MSC Logger captures and that the IdP receives. On 8090 it is a
reverse proxy in front of Keycloak, behind MSC Logger: a response of the IdP (T2, T5) changed here is the response that
MSC Logger captures and that the browser or the Client receives. Nothing is changed in the recorded trace afterwards.
"""
import asyncio, json, os, re, urllib.parse, urllib.request
from mitmproxy import http

MUT = os.environ.get('MUT', 'none')
STASH = os.environ.get('STASH')            # file with the ID Token of the previous login, for swap-T5-id_token
LOGGER = urllib.request.build_opener(urllib.request.ProxyHandler({'http': 'http://127.0.0.1:' + os.environ.get('LOGGER_PORT', '8082')}))
TOKEN = '/protocol/openid-connect/token'


def port(flow):
    return flow.client_conn.sockname[1]


def form(flow):
    return dict(urllib.parse.parse_qsl(flow.request.get_text()))


def set_form(flow, f):
    flow.request.set_text(urllib.parse.urlencode(f))


async def send(method, url, body=None, headers=None):
    """A further request of the Client, through the Client listener of MSC Logger (in a thread: it comes back to this proxy)."""
    await asyncio.get_running_loop().run_in_executor(None, _send, method, url, body, headers)


def _send(method, url, body, headers):
    try:
        LOGGER.open(urllib.request.Request(url, data=body, headers=headers or {}, method=method), timeout=15).read()
    except Exception:
        pass


def request(flow: http.HTTPFlow):
    if port(flow) != 9092 or not flow.request.path.split('?')[0].endswith(TOKEN) or flow.request.method != 'POST':
        return
    f = form(flow)
    if f.get('grant_type') != 'authorization_code':
        return
    if MUT == 'delete-T4':
        flow.response = http.Response.make(502, b'')
    elif MUT == 'tamper-T4-redirect':
        set_form(flow, dict(f, redirect_uri='http://localhost:5050/other'))
    elif MUT == 'tamper-T4-code':
        set_form(flow, dict(f, code='other-code'))
    elif MUT == 'drop-T4-authorization':
        flow.request.headers.pop('Authorization', None)
    elif MUT == 'move-T4-code-query':
        code = f.pop('code')
        set_form(flow, f)
        flow.request.path = flow.request.path + '?' + urllib.parse.urlencode({'code': code})


async def response(flow: http.HTTPFlow):
    path = flow.request.path.split('?')[0]
    token = path.endswith(TOKEN) and flow.request.method == 'POST'
    if port(flow) == 9092 and token and flow.response.status_code != 502:
        hdr = {k: v for k, v in flow.request.headers.items() if k.lower() in ('authorization', 'content-type')}
        if MUT == 'replay-T4':
            await send('POST', flow.request.url, flow.request.get_content(), hdr)
        elif MUT == 'insert-error':        # a token request with a code that the IdP never issued: the IdP answers with an error
            await send('POST', flow.request.url, urllib.parse.urlencode(dict(form(flow), code='never-issued')).encode(), hdr)
        elif MUT == 'insert-anomalous':    # a request to the token endpoint with a method that the endpoint does not expect
            await send('GET', flow.request.url.split('?')[0])
        return
    if port(flow) != 8090:
        return
    # Keycloak writes its public address (localhost:8080) in the pages and redirections: point them to this proxy
    if 'Location' in flow.response.headers:
        flow.response.headers['Location'] = flow.response.headers['Location'].replace('//localhost:8080/', '//localhost:8090/')
    if 'text/html' in flow.response.headers.get('Content-Type', ''):
        flow.response.set_text(flow.response.get_text().replace('//localhost:8080/', '//localhost:8090/'))
    loc = flow.response.headers.get('Location', '')
    if 'code=' in loc and urllib.parse.urlparse(loc).path == '/cb':          # T2
        if MUT == 'delete-T2':
            flow.response = http.Response.make(502, b'')
        elif MUT == 'tamper-T2-state':
            flow.response.headers['Location'] = re.sub(r'state=[^&]*', 'state=other-state', loc)
    if token and flow.response.status_code == 200:                            # T5
        body = json.loads(flow.response.get_text())
        previous = open(STASH).read() if STASH and os.path.exists(STASH) else None
        if STASH and 'id_token' in body:
            open(STASH, 'w').write(body['id_token'])
        if MUT == 'delete-T5':
            flow.response = http.Response.make(502, b'')
            return
        if MUT == 'tamper-T5-token_type':
            body['token_type'] = 'mac'
        elif MUT == 'drop-T5-id_token':
            body.pop('id_token', None)
        elif MUT == 'swap-T5-id_token' and previous:
            body['id_token'] = previous
        elif MUT == 'tamper-T5-cache':
            flow.response.headers['Cache-Control'] = 'no-cache'
        elif MUT == 'drop-T5-pragma':
            flow.response.headers.pop('Pragma', None)
        if MUT in ('tamper-T5-token_type', 'drop-T5-id_token', 'swap-T5-id_token'):
            flow.response.set_text(json.dumps(body))
