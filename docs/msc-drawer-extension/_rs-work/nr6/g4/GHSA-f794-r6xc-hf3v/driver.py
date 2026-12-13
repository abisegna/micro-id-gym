#!/usr/bin/env python3
"""Driver for GHSA-f794-r6xc-hf3v (CVE-2021-41580), passport-oauth2.
One run per call. Starts the shipped MSC Logger (pinned HEAD jar) with a User-Agent listener (13410)
and a Client back-channel listener (13411), drives one browser-like OAuth login through it against the
passport-oauth2 Client container and a local IdP stub, then checks the capture with the shipped model
reference-oidc-code-confidential-nonce-appaccess.json (C40/C41).
conform = IdP token endpoint returns a successful token response; attack = it returns HTTP 200 with an
error body (no access_token), the advisory precondition. Reconstruction (no public PoC).
Usage: driver.py <rel 160|161> <scen conform|attack> <n>
Env: NR6G4_SCRATCH (jar copy dir). Writes only claims/tags (events.jsonl) and the checker report."""
import json, os, re, subprocess, sys, time, urllib.parse, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__))
S = os.environ['NR6G4_SCRATCH']
JAR = os.path.join(S, 'bin', 'msc-logger-2.jar')
JAVA = '/Library/Java/JavaVirtualMachines/temurin-17.jdk/Contents/Home/bin/java'
MODEL = os.path.join(HERE, 'model', 'model.json')
P_UA, P_BACK, P_CLIENT, P_IDP = 13410, 13411, 13420, 13430
CL = f'http://localhost:{P_CLIENT}'; IDP = f'http://localhost:{P_IDP}'
rel, scen, n = sys.argv[1], sys.argv[2], sys.argv[3]
RUN = os.path.join(HERE, 'runs', rel, scen, str(n)); os.makedirs(RUN, exist_ok=True)
LOG = open(os.path.join(RUN, 'driver.log'), 'w')

def config():
    ep = [{'actor':'AS','host':f'localhost:{P_IDP}','path':'/authorize','methods':['GET']},
          {'actor':'AS','host':f'localhost:{P_IDP}','path':'/token','methods':['POST']},
          {'actor':'Client','host':f'localhost:{P_CLIENT}','path':'/login','methods':['GET']},
          {'actor':'Client','host':f'localhost:{P_CLIENT}','path':'/callback','methods':['GET']},
          {'actor':'Client','host':f'localhost:{P_CLIENT}','path':'/app','methods':['GET']},
          {'actor':'Client','host':f'localhost:{P_CLIENT}','path':'/denied','methods':['GET']}]
    return {'protocol':'OIDC','sessionId':f'{rel}-{scen}-{n}','webapp':'','eventLog':'events.jsonl',
            'keepAnomalous':True,'defaultSource':'User-Agent',
            'listeners':{str(P_UA):'User-Agent', str(P_BACK):'Client'},'endpoints':ep,
            'labels':[
              {'label':'LoginInit','generic':'Request','path':'/login'},
              {'label':'AuthRequest','generic':'Request','path':'/authorize','mandatoryParams':['response_type','client_id','redirect_uri']},
              {'label':'AuthResponse','generic':'Response','path':'/authorize','requiredParams':['code']},
              {'label':'Callback','generic':'Request','path':'/callback','mandatoryParams':['code']},
              {'label':'TokenRequest','generic':'Request','path':'/token','mandatoryParams':['grant_type']},
              {'label':'TokenResponse','generic':'Response','path':'/token'},
              {'label':'TokenResponse','generic':'Error','path':'/token'},
              {'label':'AppAccess','generic':'Request','path':'/app'}],
            'metadata':['response_type','client_id','redirect_uri','scope','state','nonce','code',
                        'grant_type','access_token','token_type','expires_in','error','error_description',
                        'Authorization','Cache-Control','Pragma','WWW-Authenticate']}

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**k): return None

class Browser:
    def __init__(self): self.jar={}; self.o=urllib.request.build_opener(urllib.request.ProxyHandler({'http':f'http://127.0.0.1:{P_UA}'}), NoRedirect)
    def req(self,url):
        h={}; nl=urllib.parse.urlparse(url).netloc
        if self.jar.get(nl): h['Cookie']='; '.join(f'{k}={v}' for k,v in self.jar[nl].items())
        r=urllib.request.Request(url,headers=h)
        try: resp=self.o.open(r,timeout=30); code,hd=resp.status,resp.headers; resp.read()
        except urllib.error.HTTPError as e: code,hd=e.code,e.headers; e.read()
        for sc in hd.get_all('Set-Cookie') or []:
            nv=sc.split(';',1)[0]; k,_,v=nv.partition('='); self.jar.setdefault(nl,{})[k.strip()]=v.strip()
        loc=hd.get('Location'); LOG.write(f'{code} {urllib.parse.urlparse(url).path}'+(' -> '+loc if loc else '')+'\n')
        return code,loc

json.dump(config(), open(os.path.join(RUN,'config.json'),'w'), indent=1)
open(os.path.join(RUN,'events.jsonl'),'w').close()  # fresh log (the proxy appends)
# set IdP scenario (direct, not through the proxy; path not in endpoints, not recorded)
urllib.request.urlopen(IDP+'/__mode?v='+('attack' if scen=='attack' else 'conform'),timeout=10).read()
proc=subprocess.Popen([JAVA,'-cp',JAR,'eu.fbk.msclogger.StandaloneProxy','config.json'],cwd=RUN,
                      stdout=open(os.path.join(RUN,'proxy.log'),'w'),stderr=subprocess.STDOUT)
for _ in range(120):
    if subprocess.run(['lsof','-ti',f'tcp:{P_UA}','-sTCP:LISTEN'],capture_output=True).stdout.strip() and \
       subprocess.run(['lsof','-ti',f'tcp:{P_BACK}','-sTCP:LISTEN'],capture_output=True).stdout.strip(): break
    time.sleep(0.25)
else: proc.terminate(); raise SystemExit('logger not listening')
try:
    b=Browser(); url=CL+'/login'
    for _ in range(8):
        code,loc=b.req(url)
        if code in (301,302,303,307,308) and loc: url=urllib.parse.urljoin(url,loc); continue
        break
finally:
    time.sleep(1.2); proc.terminate(); proc.wait(timeout=20); LOG.close()
subprocess.run([JAVA,'-cp',JAR,'eu.fbk.msclogger.conformance.Checker',MODEL,
                os.path.join(RUN,'events.jsonl'),'--json',os.path.join(RUN,'checker-report.json')],check=True)
print('done',rel,scen,n)
