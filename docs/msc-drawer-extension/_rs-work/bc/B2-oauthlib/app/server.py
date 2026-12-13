"""Small authorization server for the device authorization grant (RFC 8628) on top of oauthlib (the library under
test). The same file runs on both releases. The server keeps the device codes it issued and answers
RequestValidator.validate_device_code from that store; oauthlib 4.0.0 never calls it.
/approve?user_code=... stands for the user who authorizes the device on the verification page."""
import json, secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
import oauthlib
from oauthlib.oauth2 import RequestValidator, BearerToken
from oauthlib.oauth2.rfc6749.endpoints.token import TokenEndpoint
from oauthlib.oauth2.rfc8628.endpoints.device_authorization import DeviceAuthorizationEndpoint
from oauthlib.oauth2.rfc8628.grant_types import DeviceCodeGrant

GRANT = 'urn:ietf:params:oauth:grant-type:device_code'
CODES = {}      # device_code -> {'client_id', 'user_code', 'authorized'}


class Client:
    def __init__(self, cid):
        self.client_id = cid


class Validator(RequestValidator):
    def client_authentication_required(self, request, *a, **k):
        return False                                # the device client is public

    def authenticate_client_id(self, client_id, request, *a, **k):
        if client_id != 'device-client':
            return False
        request.client = Client(client_id)
        return True

    def validate_client_id(self, client_id, request, *a, **k):
        return client_id == 'device-client'

    def validate_grant_type(self, client_id, grant_type, client, request, *a, **k):
        return grant_type == GRANT

    def get_default_scopes(self, client_id, request, *a, **k):
        return ['profile']

    def validate_scopes(self, client_id, scopes, client, request, *a, **k):
        return set(scopes) <= {'profile'}

    def save_token(self, token, request, *a, **k):
        pass

    def validate_device_code(self, client_id, code, request, *a, **k):
        d = CODES.get(code)
        if d is None or d['client_id'] != client_id:
            return None                              # not a code this server issued: invalid_grant
        if not d['authorized']:
            return DeviceCodeGrant.DEVICE_CODE_PENDING
        request.scopes = ['profile']
        request.user = 'alice'
        return DeviceCodeGrant.DEVICE_CODE_AUTHORIZED


V = Validator()
DEVICE = DeviceAuthorizationEndpoint(V, verification_uri='http://localhost:12311/device', expires_in=600, interval=5)
TOKEN = TokenEndpoint(default_grant_type=GRANT, default_token_type=BearerToken(V), grant_types={GRANT: DeviceCodeGrant(V)})


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, status, body, headers=None):
        b = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(status)
        for k, v in (headers or {'Content-Type': 'application/json'}).items():
            self.send_header(k, v)
        self.send_header('Content-Length', str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == '/version':
            return self.reply(200, {'oauthlib': oauthlib.__version__})
        if u.path == '/approve':
            uc = parse_qs(u.query).get('user_code', [''])[0]
            for d in CODES.values():
                if d['user_code'] == uc:
                    d['authorized'] = True
                    return self.reply(200, {'approved': True})
            return self.reply(404, {'approved': False})
        self.reply(404, {})

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', '0'))).decode()
        headers = {'Content-Type': self.headers.get('Content-Type', '')}
        u = urlparse(self.path)
        if u.path == '/device_authorization':
            h, data, status = DEVICE.create_device_authorization_response('http://localhost:12311' + self.path, 'POST', body, headers)
            if status == 200 and isinstance(data, dict) and 'device_code' in data:
                CODES[data['device_code']] = {'client_id': parse_qs(body).get('client_id', [''])[0], 'user_code': data['user_code'], 'authorized': False}
            return self.reply(status, data if not isinstance(data, dict) else json.dumps(data), h or None)
        if u.path == '/token':
            h, data, status = TOKEN.create_token_response('http://localhost:12311' + self.path, 'POST', body, headers)
            return self.reply(status, data, h)
        self.reply(404, {})


ThreadingHTTPServer(('0.0.0.0', 12311), H).serve_forever()
