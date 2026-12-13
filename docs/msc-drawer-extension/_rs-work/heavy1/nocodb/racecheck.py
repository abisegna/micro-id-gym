import base64,hashlib,json,secrets,urllib.request,urllib.error,urllib.parse,threading
B="http://localhost:13050"
def call(url,data=None,headers=None):
    r=urllib.request.Request(url,data=data,headers=headers or {},method="POST" if data is not None else "GET")
    try:
        x=urllib.request.urlopen(r,timeout=30); return x.status,x.read().decode()
    except urllib.error.HTTPError as e: return e.code,e.read().decode()
st,b=call(B+"/api/v1/auth/user/signin",json.dumps({"email":"admin@ex.com","password":"Password123!"}).encode(),{"Content-Type":"application/json"})
tok=json.loads(b)["token"]
def newclient():
    st,b=call(B+"/api/v2/internal/nc/nc?operation=oAuthClientCreate",json.dumps({"client_name":"m","client_type":"public","redirect_uris":["http://localhost:13050/cb"],"allowed_grant_types":["authorization_code","refresh_token"]}).encode(),{"xc-auth":tok,"Content-Type":"application/json"})
    return json.loads(b)["client_id"]
cid=newclient()
def getcode():
    ver=base64.urlsafe_b64encode(secrets.token_bytes(40)).rstrip(b"=").decode()
    chal=base64.urlsafe_b64encode(hashlib.sha256(ver.encode()).digest()).rstrip(b"=").decode()
    st,b=call(B+"/api/v2/oauth/authorize",json.dumps({"client_id":cid,"redirect_uri":"http://localhost:13050/cb","approved":True,"code_challenge":chal,"code_challenge_method":"S256","state":secrets.token_hex(10)}).encode(),{"xc-auth":tok,"Content-Type":"application/json"})
    ru=json.loads(b)["redirect_url"]; return urllib.parse.parse_qs(urllib.parse.urlparse(ru).query)["code"][0],ver
N=8; dbl=0
for k in range(N):
    code,ver=getcode(); res={}
    def ex(i):
        body=urllib.parse.urlencode({"grant_type":"authorization_code","code":code,"redirect_uri":"http://localhost:13050/cb","code_verifier":ver,"client_id":cid}).encode()
        st,b=call(B+"/api/v2/oauth/token",body,{"Content-Type":"application/x-www-form-urlencoded"})
        try:j=json.loads(b)
        except:j={}
        res[i]=("access_token" in j)
    ts=[threading.Thread(target=ex,args=(i,)) for i in range(2)]
    for t in ts:t.start()
    for t in ts:t.join()
    ok=sum(1 for v in res.values() if v)
    if ok==2: dbl+=1
    print(f"trial {k}: successes={ok}")
print(f"double-success {dbl}/{N}")
