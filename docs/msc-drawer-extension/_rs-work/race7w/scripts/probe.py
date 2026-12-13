import base64, hashlib, http.cookiejar, json, re, secrets, sys, urllib.parse, urllib.request, urllib.error
import socket, ssl, threading, time
BASE="http://127.0.0.1:13200"
env=json.load(open('/private/tmp/claude-501/s/326614501222/scratchpad/race7w/env.json'))
N=int(sys.argv[1]) if len(sys.argv)>1 else 20
class NoRedir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**k): return None
def mkop(jar=None):
    hs=[NoRedir()]
    if jar is not None: hs.append(urllib.request.HTTPCookieProcessor(jar))
    return urllib.request.build_opener(*hs)
def call(op,url,data=None,hdr=None):
    r=urllib.request.Request(url,data=data,headers=hdr or {},method="POST" if data is not None else "GET")
    try:
        x=op.open(r,timeout=30); return x.status,x.headers,x.read().decode("utf8","replace")
    except urllib.error.HTTPError as e:
        return e.code,e.headers,e.read().decode("utf8","replace")
jar=http.cookiejar.CookieJar(); ua=mkop(jar)
email="u"+secrets.token_hex(5)+"@example.invalid"
st,_,_=call(ua,BASE+"/api/auth/sign-up/email",json.dumps({"email":email,"password":env["USER_PW"],"name":"U"}).encode(),{"Content-Type":"application/json","Origin":BASE})
print("sign-up",st)
verifier=secrets.token_urlsafe(32)
challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
q=urllib.parse.urlencode({"client_id":env["CLIENT_ID"],"redirect_uri":env["REDIRECT_URI"],"response_type":"code","scope":"openid","state":secrets.token_hex(8),"code_challenge":challenge,"code_challenge_method":"S256"})
st,h,b=call(ua,BASE+"/api/auth/oauth2/authorize?"+q)
print("authorize",st,"loc=",h.get("Location","")[:80])
m=re.search(r"[?&]code=([^&]+)",h.get("Location",""))
code=urllib.parse.unquote(m.group(1))
# Build raw HTTP request bytes for the token endpoint, send over N raw sockets opened and released together
fields={"grant_type":"authorization_code","code":code,"redirect_uri":env["REDIRECT_URI"],"client_id":env["CLIENT_ID"],"client_secret":env["CLIENT_SECRET"],"code_verifier":verifier}
body=urllib.parse.urlencode(fields)
req=("POST /api/auth/oauth2/token HTTP/1.1\r\nHost: localhost:13200\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s"%(len(body),body)).encode()
# Pre-open N connections, then release the send simultaneously with a barrier
socks=[]
for i in range(N):
    s=socket.create_connection(("127.0.0.1",13200),timeout=30); socks.append(s)
barrier=threading.Barrier(N)
results=[None]*N
def fire(i):
    s=socks[i]; barrier.wait()
    s.sendall(req)
    data=b""
    try:
        while True:
            chunk=s.recv(65536)
            if not chunk: break
            data+=chunk
    except Exception as e:
        data=("ERR %s"%e).encode()
    s.close()
    txt=data.decode("utf8","replace")
    results[i]="access_token" in txt
ts=[threading.Thread(target=fire,args=(i,)) for i in range(N)]
t0=time.time()
for t in ts: t.start()
for t in ts: t.join()
dt=time.time()-t0
succ=sum(1 for r in results if r)
print("N=%d sockets opened, released together via barrier; elapsed=%.3fs; TOKENS_ISSUED=%d"%(N,dt,succ))
