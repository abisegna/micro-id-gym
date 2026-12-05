"""Minimal SAML 2.0 Service Provider for the MSC Drawer evaluation, standard library only.

Web Browser SSO profile, SP-initiated, AuthnRequest over the HTTP-Redirect binding and Response over HTTP-POST:
  GET  /login -> 302 to the IdP with SAMLRequest (DEFLATE + Base64) and RelayState
  POST /acs   -> checks the Response, then 302 to /app (the login is completed)
  GET  /app   -> page shown after a completed login
It is a test SP: it does not verify XML signatures (MSC Checker records only whether they are present).

Environment variables:
  SP_ENTITY_ID        Issuer of the AuthnRequest (default msc-sp; msc-sp-lax and msc-sp-unsigned select other clients)
  ACS_URL             AssertionConsumerServiceURL sent in the AuthnRequest (default http://localhost:5060/acs)
  CHECK_INRESPONSETO  1 (default) rejects a Response whose InResponseTo differs from the ID of its AuthnRequest;
                      0 skips the check (deliberately vulnerable)
  IDP_SSO             SSO endpoint of the IdP (default http://localhost:8080/realms/msc-study/protocol/saml)
  OUTCOME_LOG         if set, one line per POST to /acs with the decision of the SP (no values)
"""
import base64, datetime, http.cookies, http.server, os, secrets, sys, urllib.parse, zlib
import xml.etree.ElementTree as ET

SAMLP = 'urn:oasis:names:tc:SAML:2.0:protocol'
SAML = 'urn:oasis:names:tc:SAML:2.0:assertion'
ENTITY = os.environ.get('SP_ENTITY_ID', 'msc-sp')
ACS = os.environ.get('ACS_URL', 'http://localhost:5060/acs')
IDP_SSO = os.environ.get('IDP_SSO', 'http://localhost:8080/realms/msc-study/protocol/saml')
CHECK = os.environ.get('CHECK_INRESPONSETO', '1') == '1'
OUTCOME_LOG = os.environ.get('OUTCOME_LOG')
SESSIONS = {}


def log(decision):
    if OUTCOME_LOG:
        with open(OUTCOME_LOG, 'a') as f:
            f.write(f'acs {decision}\n')


def authn_request(req_id):
    now = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    xml = (f'<samlp:AuthnRequest xmlns:samlp="{SAMLP}" xmlns:saml="{SAML}" ID="{req_id}" Version="2.0" '
           f'IssueInstant="{now}" Destination="{IDP_SSO}" AssertionConsumerServiceURL="{ACS}" '
           f'ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">'
           f'<saml:Issuer>{ENTITY}</saml:Issuer></samlp:AuthnRequest>')
    c = zlib.compressobj(wbits=-15)
    return base64.b64encode(c.compress(xml.encode()) + c.flush()).decode()


def parse_response(encoded):
    xml = base64.b64decode(encoded)
    if b'<!DOCTYPE' in xml or b'<!ENTITY' in xml:     # no DTDs in SAML messages
        raise ValueError('DTD in the Response')
    return ET.fromstring(xml)


class Handler(http.server.BaseHTTPRequestHandler):
    def _sid(self):
        c = http.cookies.SimpleCookie(self.headers.get('Cookie', ''))
        return c['spsid'].value if 'spsid' in c and c['spsid'].value in SESSIONS else None

    def _send(self, code, body, headers=()):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        if u.path == '/login':
            sid, req_id, relay = secrets.token_urlsafe(16), 'id-' + secrets.token_hex(16), secrets.token_urlsafe(12)
            SESSIONS[sid] = {'id': req_id, 'relay': relay, 'user': None}
            q = urllib.parse.urlencode({'SAMLRequest': authn_request(req_id), 'RelayState': relay})
            self._send(302, '', [('Location', IDP_SSO + '?' + q), ('Set-Cookie', f'spsid={sid}; Path=/; HttpOnly')])
        elif u.path == '/app':
            sid = self._sid()
            if sid and SESSIONS[sid]['user']:
                self._send(200, '<p>Login completed (SAML).</p>')
            else:
                self._send(401, '<p>Not logged in.</p>')
        else:
            self._send(200, f'<p>MSC study SP ({ENTITY}, CHECK_INRESPONSETO={int(CHECK)}). <a href="/login">Log in</a></p>')

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        if u.path != '/acs':
            return self._send(404, '')
        n = int(self.headers.get('Content-Length', '0'))
        form = dict(urllib.parse.parse_qsl(self.rfile.read(n).decode()))
        sid = self._sid()
        try:
            root = parse_response(form.get('SAMLResponse', ''))
        except Exception:
            log('rejected malformed')
            return self._send(400, '<p>Invalid SAMLResponse: request rejected.</p>')
        status = root.find(f'{{{SAMLP}}}Status/{{{SAMLP}}}StatusCode')
        if status is None or not status.get('Value', '').endswith(':Success'):
            log('rejected status')
            return self._send(400, '<p>Authentication failed at the IdP.</p>')
        if CHECK and (not sid or root.get('InResponseTo') != SESSIONS[sid]['id']):
            log('rejected inresponseto')
            return self._send(400, '<p>Invalid InResponseTo: request rejected.</p>')
        name_id = root.find(f'.//{{{SAML}}}NameID')
        if sid:
            SESSIONS[sid]['user'] = name_id.text if name_id is not None else 'unknown'
        log('accepted')
        self._send(302, '', [('Location', '/app')])

    def log_message(self, fmt, *args):
        sys.stderr.write('SP %s\n' % (fmt % args))


if __name__ == '__main__':
    http.server.ThreadingHTTPServer(('127.0.0.1', int(os.environ.get('PORT', '5060'))), Handler).serve_forever()
