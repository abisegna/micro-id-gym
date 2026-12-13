import http.server,sys,os
# serve.py <jwks-file> <port>
JW=sys.argv[1]; PORT=int(sys.argv[2])
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s):
        if s.path.split('?')[0]=='/token_keys':
            b=open(JW,'rb').read(); s.send_response(200); s.send_header('Content-Type','application/json')
            s.send_header('Content-Length',str(len(b))); s.end_headers(); s.wfile.write(b)
        else:
            s.send_response(404); s.end_headers(); s.wfile.write(b'nf')
    def log_message(s,*a): pass
http.server.HTTPServer(('0.0.0.0',PORT),H).serve_forever()
