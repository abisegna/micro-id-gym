"""Routes a browser that has no proxy setting (the browser pane of the desktop app) through the MSC Logger.

Listens on the public ports of the Client (5050) and of Keycloak (8080), whose servers run on 5051 and 8090.
A request from the browser is sent to the logger listener of the User-Agent (8081) as a proxy request, marked with
the header X-Holdout-Hop; the logger forwards it to the public port again, where the marked request (or a request of
the Client, which already went through the logger listener 8082) is passed to the real server. Each message is thus
logged once, by the unchanged logger, with the same host, path, parameters and headers as without the shim (plus the
marker header, which is not in the metadata of the configuration). When the file "capturing" does not exist, requests
go straight to the server and nothing is logged (used to log out between traces).

Usage: python3 -I shim.py   (from this directory)
"""
import os, socket, threading

HERE = os.path.dirname(os.path.abspath(__file__))
ROUTES = {5050: 5051, 8080: 8090}
LOGGER = ('127.0.0.1', 8081)
MARK = b'X-Holdout-Hop: 1\r\n'


def read_request(c):
    buf = b''
    while b'\r\n\r\n' not in buf:
        d = c.recv(65536)
        if not d:
            return None
        buf += d
    head, body = buf.split(b'\r\n\r\n', 1)
    n = 0
    for l in head.split(b'\r\n')[1:]:
        if l.lower().startswith(b'content-length:'):
            n = int(l.split(b':', 1)[1])
    while len(body) < n:
        d = c.recv(65536)
        if not d:
            break
        body += d
    return head, body


def relay(dst, data):
    with socket.create_connection(dst, timeout=30) as u:
        u.sendall(data)
        out = b''
        while True:
            d = u.recv(65536)
            if not d:
                return out
            out += d


def handle(c, port):
    with c:
        r = read_request(c)
        if not r:
            return
        head, body = r
        lines = head.split(b'\r\n')
        hdrs = [l for l in lines[1:] if not l.lower().startswith((b'connection:', b'keep-alive:', b'proxy-connection:'))]
        marked = any(l.lower().startswith(b'x-holdout-hop:') for l in hdrs)
        client = any(l.lower().startswith(b'user-agent: python-urllib') for l in hdrs)
        if marked or client or not os.path.exists(os.path.join(HERE, 'capturing')):
            hdrs = [l for l in hdrs if not l.lower().startswith(b'x-holdout-hop:')]
            data = lines[0] + b'\r\n' + b'\r\n'.join(hdrs) + b'\r\nConnection: close\r\n\r\n' + body
            resp = relay(('127.0.0.1', ROUTES[port]), data)
        else:
            method, target, version = lines[0].split(b' ', 2)
            line = b' '.join([method, b'http://localhost:%d' % port + target, version])
            data = line + b'\r\n' + b'\r\n'.join(hdrs) + b'\r\n' + MARK + b'\r\n' + body
            resp = relay(LOGGER, data)
        c.sendall(resp)


def serve(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('127.0.0.1', port))
    s.listen(64)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c, port), daemon=True).start()


if __name__ == '__main__':
    for p in ROUTES:
        threading.Thread(target=serve, args=(p,), daemon=True).start()
    print('shim listening on', list(ROUTES), flush=True)
    threading.Event().wait()
