import json,os,socket,subprocess,time,hashlib,urllib.request,urllib.error,sys
HERE=os.path.dirname(os.path.abspath(__file__))
PY=os.path.join(HERE,'..','venv','bin','python')
JAVA='<JAVA17>'
RSJAR='<REPO>/docs/msc-drawer-extension/_rs-work/tool/msc-logger-2-rs.jar'
OUTBASE='<REPO>/docs/msc-drawer-extension/_rs-work/runDnet/steeltoe/runs'
JWKS_B=os.path.join(HERE,'jwks-b.json')
PROXY_PORT=12570; RS_PORT=12562
IDP_A='http://host.docker.internal:12560'; IDP_B='http://host.docker.internal:12561'
ISS_A=IDP_A+'/oauth/token'; ISS_B=IDP_B+'/oauth/token'; AUD_B='api-b'
IMG='mcr.microsoft.com/dotnet/sdk:8.0'
def sh(c): return subprocess.run(c,shell=True,capture_output=True,text=True)
def mint(signer,iss,aud,expired=False):
    a=[PY,os.path.join(HERE,'idp.py'),'mint',signer,iss,aud]+(['1'] if expired else [])
    return subprocess.run(a,capture_output=True,text=True).stdout.strip()
def port_ready(port,tries=120,delay=0.5):
    for _ in range(tries):
        try: socket.create_connection(('127.0.0.1',port),timeout=1).close(); return True
        except OSError: time.sleep(delay)
    return False
def rs_start(pubdir):
    sh('docker rm -f msc-dnet-rs 2>/dev/null')
    sh(f'docker run -d --name msc-dnet-rs -p {RS_PORT}:{RS_PORT} --add-host=host.docker.internal:host-gateway '
       f'-e IDP_A={IDP_A} -e IDP_B={IDP_B} -v "{os.path.dirname(HERE)}":/work -w /work/steeltoe/{pubdir} {IMG} '
       f'dotnet rs.dll')
    # wait for health
    for _ in range(120):
        try:
            with urllib.request.urlopen(f'http://localhost:{RS_PORT}/health',timeout=2) as r:
                if r.status==200: return True
        except Exception: time.sleep(0.5)
    return False
def rs_stop(): sh('docker rm -f msc-dnet-rs 2>/dev/null')
def direct_get(path,token):
    req=urllib.request.Request(f'http://localhost:{RS_PORT}{path}',method='GET')
    req.add_header('Authorization','Bearer '+token)
    try:
        with urllib.request.urlopen(req,timeout=20) as r: return r.status
    except urllib.error.HTTPError as e: return e.code
    except Exception as e: return 'ERR:%s'%e
def proxy_get(path,token):
    req=urllib.request.Request(f'http://localhost:{RS_PORT}{path}',method='GET')
    req.add_header('Authorization','Bearer '+token)
    op=urllib.request.build_opener(urllib.request.ProxyHandler({'http':'http://127.0.0.1:%d'%PROXY_PORT}))
    try:
        with op.open(req,timeout=20) as r: return r.status
    except urllib.error.HTTPError as e: return e.code
    except Exception as e: return 'ERR:%s'%e
def logger_cfg(outdir):
    cfg={"protocol":"OIDC","sessionId":"runDnet-steeltoe","webapp":"","eventLog":"events.jsonl",
      "keepAnomalous":True,"defaultSource":"User-Agent","listeners":{str(PROXY_PORT):"User-Agent"},
      "endpoints":[{"actor":"Client","host":f"localhost:{RS_PORT}","path":"/b"}],
      "labels":[{"label":"AppAccess","generic":"Request","path":"/b"}],
      "metadata":["error","message","WWW-Authenticate"],
      "presentedTokens":{"bearer":True,"cookies":[],"headers":[],"params":[],"actors":["Client"],"jwks":[JWKS_B]}}
    json.dump(cfg,open(os.path.join(outdir,'logger-config.json'),'w'),indent=1)
def write_model(path):
    def c(cid,field,**kw): return dict(id=cid,type='presented',field=field,**kw)
    cons=[c('R1','presented_token.aud',values=[AUD_B],multiValued=True,missing='fail'),
          c('R2','presented_token.iss',values=[ISS_B],missing='fail'),
          c('R3','presented_token.time',values=['valid']),
          c('R4','presented_token.alg',**{'not':['none','']},missing='fail'),
          c('R5','presented_token.signature',values=['valid'],notEvaluable=['unverifiable']),
          {'id':'R6','type':'notServedIfViolated','violated':['R1','R2','R3','R4','R5']}]
    m={'name':'Steeltoe CVE-2026-50202 (GHSA-7fqc-p256-7pwj) cross-scheme kid cache','transitions':[],
       'presentation':{'to':'Client','required':True,'paths':['/b'],'servedStatus':'2\\d\\d','deniedFields':['error']},
       'constraints':cons}
    json.dump(m,open(path,'w'),indent=1)
def scrub(outdir,tokens):
    for f in os.listdir(outdir):
        p=os.path.join(outdir,f)
        if not os.path.isfile(p): continue
        try: t=open(p).read()
        except Exception: continue
        t2=t
        for tok in tokens:
            if tok and len(tok)>6: t2=t2.replace(tok,'redacted:'+hashlib.sha256(tok.encode()).hexdigest()[:12])
        if t2!=t: open(p,'w').write(t2)
def check(outdir,model):
    rel=os.path.relpath(model,outdir)
    subprocess.run([JAVA,'-cp',RSJAR,'eu.fbk.msclogger.conformance.Checker',rel,'events.jsonl','--json','checker-report.json'],
                   cwd=outdir,capture_output=True,text=True)
    rep=json.load(open(os.path.join(outdir,'checker-report.json')))
    if isinstance(rep,list): rep=rep[0]
    return {'codes':sorted(v['code'] for v in rep.get('violations',[])),
            'status':{c['id']:c['status'] for c in rep.get('constraints',[])}}
def run_one(rel,pubdir,scen,n,model):
    outdir=os.path.join(OUTBASE,f'{rel}-{scen}-{n}'); os.makedirs(outdir,exist_ok=True)
    ev=os.path.join(outdir,'events.jsonl')
    if os.path.exists(ev): os.remove(ev)
    logger_cfg(outdir)
    # fresh RS each run (clean cache)
    assert rs_start(pubdir),'RS did not become healthy'
    prime=None
    if scen=='attack': prime=mint('A',ISS_A,'api-a')  # prime scheme A, signed keyA
    tok = mint('A',ISS_B,AUD_B) if scen=='attack' else mint('B',ISS_B,AUD_B)  # attack: forged signed keyA; conforming: genuine signed keyB
    prime_status=direct_get('/a',prime) if prime else None   # DIRECT, not recorded
    # start proxy
    sh(f'lsof -ti tcp:{PROXY_PORT} -sTCP:LISTEN | xargs -r kill 2>/dev/null'); time.sleep(0.3)
    proc=subprocess.Popen([JAVA,'-cp',RSJAR,'eu.fbk.msclogger.StandaloneProxy','logger-config.json'],
          cwd=outdir,stdout=open(os.path.join(outdir,'proxy.log'),'w'),stderr=subprocess.STDOUT)
    port_ready(PROXY_PORT); time.sleep(0.7)
    served=proxy_get('/b',tok)
    time.sleep(1.2); proc.terminate()
    try: proc.wait(10)
    except subprocess.TimeoutExpired: proc.kill()
    rs_stop()
    scrub(outdir,[t for t in [prime,tok] if t])
    res=check(outdir,model)
    res.update({'rel':rel,'scen':scen,'n':n,'prime_status':prime_status,'served':served})
    return res
def main():
    os.makedirs(OUTBASE,exist_ok=True)
    model=os.path.join(OUTBASE,'model.json'); write_model(model)
    only=sys.argv[sys.argv.index('--only')+1] if '--only' in sys.argv else None
    summ=[]
    for rel,pub in (('affected','pub-4.1.0'),('fixed','pub-4.2.0')):
        if only and rel!=only: continue
        for scen in ('conforming','attack'):
            for n in range(1,6):
                r=run_one(rel,pub,scen,n,model); summ.append(r)
                print(json.dumps({k:r[k] for k in('rel','scen','n','prime_status','served','codes')}),flush=True)
    path=os.path.join(OUTBASE,'summary.json')
    old=json.load(open(path)) if (os.path.exists(path) and only) else []
    old=[x for x in old if not (only and x.get('rel')==only)]
    json.dump(old+summ,open(path,'w'),indent=1); print('wrote',path)
if __name__=='__main__': main()
