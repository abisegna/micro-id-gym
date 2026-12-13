import http.server, os
D=os.environ.get('D','/idp')
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s):
        m={'/.well-known/openid-configuration':'disco.json','/keys':'jwks.json'}
        f=m.get(s.path.split('?')[0])
        if not f:
            s.send_response(404); s.end_headers(); s.wfile.write(b'nf'); return
        b=open(os.path.join(D,f),'rb').read()
        s.send_response(200); s.send_header('Content-Type','application/json')
        s.send_header('Content-Length',str(len(b))); s.end_headers(); s.wfile.write(b)
    def log_message(s,*a): pass
http.server.HTTPServer(('0.0.0.0',5556),H).serve_forever()
