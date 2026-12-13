"""A two-page website in front of a library Client, for the SSO-Monitor runs: the libraries' demo Clients have no login
page (GET /login answers with the redirect to the IdP), and SSO-Monitor looks for a login page with an SSO button.
/ links to /login; /login has one link, 'Log in with Keycloak', to the Client's login endpoint. Same pages for every
case and release; only the link target (the Client's login URL) is an argument.
Usage: front.py PORT CLIENT_LOGIN_URL"""
import http.server, sys
PORT, TARGET = int(sys.argv[1]), sys.argv[2]
HOME = '<!doctype html><html><head><title>Example site</title></head><body><h1>Example site</h1><p><a href="/login">Login</a></p></body></html>'
LOGIN = ('<!doctype html><html><head><title>Log in - Example site</title></head><body><h1>Log in</h1>'
         f'<p><a id="sso-keycloak" href="{TARGET}">Log in with Keycloak</a></p></body></html>')


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        p = self.path.split('?')[0]
        body = HOME if p == '/' else LOGIN if p == '/login' else None
        self.send_response(200 if body else 404); self.send_header('Content-Type', 'text/html; charset=utf-8' if body else 'text/plain')
        b = (body or 'Not found').encode(); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)

    def log_message(self, *a): sys.stderr.write('%s %s\n' % (self.log_date_time_string(), a[0] % a[1:]))


http.server.ThreadingHTTPServer(('127.0.0.1', PORT), H).serve_forever()
