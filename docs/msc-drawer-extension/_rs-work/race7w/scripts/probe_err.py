import base64,hashlib,http.cookiejar,json,re,secrets,socket,threading,time,urllib.parse,urllib.request,urllib.error,sys
BASE="http://127.0.0.1:13200"; env=json.load(open('env.json')); N=int(sys.argv[1]) if len(sys.argv)>1 else 4
class NR(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**k): return None
def op(j=None):
    h=[NR()]
    if j is not None: h.append(urllib.request.HTTPCookieProcessor(j))
    return urllib.request.build_opener(*h)
def call(o,u,d=None,h=None):
    r=urllib.request.Request(u,data=d,headers=h or {},method="POST" if d is not None else "GET")
    try:
        x=o.open(r,timeout=60); return x.status,{k.lower():v for k,v in x.headers.items()},x.read().decode()
    except urllib.error.HTTPError as e: return e.code,{k.lower():v for k,v in e.headers.items()},e.read().decode()
j=http.cookiejar.CookieJar(); ua=op(j)
call(ua,BASE+"/api/auth/sign-up/email",json.dumps({"email":"u"+secrets.token_hex(4)+"@example.invalid","password":env["USER_PW"],"name":"U"}).encode(),{"Content-Type":"application/json","Origin":BASE})
v=secrets.token_urlsafe(32); c=base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
q=urllib.parse.urlencode({"client_id":env["CLIENT_ID"],"redirect_uri":env["REDIRECT_URI"],"response_type":"code","scope":"openid","state":"s","code_challenge":c,"code_challenge_method":"S256"})
_,h,_=call(ua,BASE+"/api/auth/oauth2/authorize?"+q)
code=urllib.parse.unquote(re.search(r"code=([^&]+)",h["location"]).group(1))
body=urllib.parse.urlencode({"grant_type":"authorization_code","code":code,"redirect_uri":env["REDIRECT_URI"],"client_id":env["CLIENT_ID"],"client_secret":env["CLIENT_SECRET"],"code_verifier":v})
req=("POST /api/auth/oauth2/token HTTP/1.1\r\nHost: localhost:13200\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s"%(len(body),body)).encode()
socks=[socket.create_connection(("127.0.0.1",13200),timeout=60) for _ in range(N)]
bar=threading.Barrier(N); res=[None]*N
def fire(i):
    bar.wait(); socks[i].sendall(req); data=b""
    while True:
        ch=socks[i].recv(65536)
        if not ch: break
        data+=ch
    socks[i].close(); txt=data.decode("utf8","replace")
    status=txt.split("\r\n")[0]; bd=txt.split("\r\n\r\n",1)[-1]
    res[i]=(status, bd[-200:])
ts=[threading.Thread(target=fire,args=(i,)) for i in range(N)]
[t.start() for t in ts]; [t.join() for t in ts]
for i,r in enumerate(res): print(i, r[0], "|", r[1][:160])
