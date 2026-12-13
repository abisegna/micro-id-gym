import json,os,socket,subprocess,time,hashlib,sys,urllib.request
HERE=os.path.dirname(os.path.abspath(__file__))
PY=os.path.join(HERE,'..','venv','bin','python')
JAVA='<JAVA17>'
JAR='<REPO>/frontend/msc-logger-2/msc-logger-2.jar'
SHIPPED='<REPO>/frontend/msc-logger-2/config/reference-saml-sso.json'
RUNROOT='<REPO>/docs/msc-drawer-extension/_rs-work/runDnet/sustainsys'
IMG='mcr.microsoft.com/dotnet/sdk:8.0'
SP_PORT=12580; IDP_PORT=12581; PROXY_PORT=12582
IDP1_ENTITY=f'http://localhost:{IDP_PORT}/mini-idp/idp1'; IDP1_SSO=f'http://localhost:{IDP_PORT}/sso?as=idp1'
IDP2_ENTITY=f'http://localhost:{IDP_PORT}/mini-idp/idp2'; IDP2_SSO=f'http://localhost:{IDP_PORT}/sso?as=idp2'
ACS=f'http://localhost:{SP_PORT}/Saml2/Acs'
METADATA=["SAMLRequest","SAMLResponse","RelayState","SAMLMessage","ID","InResponseTo","Destination",
          "AssertionConsumerServiceURL","ProtocolBinding","Issuer","StatusCode","Assertion","Audience",
          "Recipient","SubjectInResponseTo","ResponseSignature","AssertionSignature","username",
          "SignedSubjectNameID","SubjectConfirmationMethod","AssertionTime","RedirectSignature"]
def sh(c): return subprocess.run(c,shell=True,capture_output=True,text=True)
def fp(name):
    return subprocess.run([PY,os.path.join(HERE,'mini_idp.py'),'cert',name,'/dev/stdout'],
        capture_output=True).stdout  # not used; compute below
def cert_fp(certpath):
    import hashlib; return hashlib.sha256(open(certpath,'rb').read()).hexdigest()
def make_model(outpath, two_idp):
    m=json.load(open(SHIPPED))
    for c in m['constraints']:
        if c['id']=='S1': c['values']=[ACS]
        if c['id']=='S20': c['map']={IDP1_SSO:IDP1_ENTITY}
    ts={IDP1_ENTITY:[cert_fp(os.path.join(HERE,'certs','idp1.cer'))]}
    if two_idp: ts[IDP2_ENTITY]=[cert_fp(os.path.join(HERE,'certs','idp2.cer'))]
    m['trustedSigners']=ts
    json.dump(m,open(outpath,'w'),indent=1)
def logger_cfg(outdir,name):
    cfg={"protocol":"SAML","sessionId":name,"webapp":"","eventLog":"events.jsonl","keepAnomalous":True,
      "defaultSource":"User-Agent","listeners":{str(PROXY_PORT):"User-Agent"},
      "endpoints":[
        {"actor":"IdP","host":f"localhost:{IDP_PORT}","path":"/sso","methods":["GET"]},
        {"actor":"SP","host":f"localhost:{SP_PORT}","path":"/Saml2/SignIn","methods":["GET"]},
        {"actor":"SP","host":f"localhost:{SP_PORT}","path":"/Saml2/Acs","methods":["POST"],"contentTypes":["application/x-www-form-urlencoded"]},
        {"actor":"SP","host":f"localhost:{SP_PORT}","path":"/loggedin","methods":["GET"]},
        {"actor":"SP","host":f"localhost:{SP_PORT}","path":"/","methods":["GET"]},
      ],
      "labels":[
        {"label":"LoginInit","generic":"Request","path":"/Saml2/SignIn"},
        {"label":"AuthnRedirect","generic":"Response","path":"/Saml2/SignIn","requiredParams":["SAMLRequest"]},
        {"label":"AuthnRequest","generic":"Request","path":"/sso","requiredParams":["SAMLRequest"],"mandatoryParams":["ID","Issuer"]},
        {"label":"SAMLResponse","generic":"Response","path":"/sso","requiredParams":["SAMLResponse"]},
        {"label":"ACS","generic":"Request","path":"/Saml2/Acs","mandatoryParams":["SAMLResponse"]},
        {"label":"AppAccess","generic":"Request","path":"/loggedin"},
      ],
      "metadata":METADATA}
    json.dump(cfg,open(os.path.join(outdir,'config.json'),'w'),indent=1)
def sp_start(pub,two_idp):
    sh('docker rm -f msc-dnet-sp 2>/dev/null')
    env=(f'-e IDP1_ENTITY={IDP1_ENTITY} -e IDP1_SSO="{IDP1_SSO}" -e IDP1_CERT=/work/sustainsys/certs/idp1.cer ')
    if two_idp: env+=(f'-e IDP2_ENTITY={IDP2_ENTITY} -e IDP2_SSO="{IDP2_SSO}" -e IDP2_CERT=/work/sustainsys/certs/idp2.cer ')
    sh(f'docker run -d --name msc-dnet-sp -p {SP_PORT}:{SP_PORT} {env} '
       f'-v <SCRATCH>:/work -w /work/sustainsys/{pub} {IMG} dotnet sp.dll')
    for _ in range(80):
        try:
            with urllib.request.urlopen(f'http://localhost:{SP_PORT}/health',timeout=2) as r:
                if r.status==200: return True
        except Exception: time.sleep(0.5)
    return False
def sp_stop(): sh('docker rm -f msc-dnet-sp 2>/dev/null')
def port_ready(port,tries=80,delay=0.3):
    for _ in range(tries):
        try: socket.create_connection(('127.0.0.1',port),timeout=1).close(); return True
        except OSError: time.sleep(delay)
    return False
def check(outdir,model):
    rel=os.path.relpath(model,outdir)
    subprocess.run([JAVA,'-cp',JAR,'eu.fbk.msclogger.conformance.Checker',rel,'events.jsonl','--json','checker-report.json'],
                   cwd=outdir,capture_output=True,text=True)
    rep=json.load(open(os.path.join(outdir,'checker-report.json'))); rep=rep[0] if isinstance(rep,list) else rep
    return {'codes':sorted(v['code'] for v in rep.get('violations',[])),
            'status':{c['id']:c['status'] for c in rep.get('constraints',[])}}
def run_one(case,rel,pub,scen,n,mode,two_idp,model):
    outdir=os.path.join(RUNROOT,case,'runs',f'{rel}-{scen}-{n}'); os.makedirs(outdir,exist_ok=True)
    ev=os.path.join(outdir,'events.jsonl')
    if os.path.exists(ev): os.remove(ev)
    logger_cfg(outdir,f'{case}-{rel}-{scen}-{n}')
    sh(f'lsof -ti tcp:{PROXY_PORT} -sTCP:LISTEN | xargs -r kill 2>/dev/null'); time.sleep(0.2)
    proc=subprocess.Popen([JAVA,'-cp',JAR,'eu.fbk.msclogger.StandaloneProxy','config.json'],cwd=outdir,
          stdout=open(os.path.join(outdir,'proxy.log'),'w'),stderr=subprocess.STDOUT)
    port_ready(PROXY_PORT); time.sleep(0.6)
    usemode = 'bearer' if scen=='conforming' else mode
    d=subprocess.run([PY,os.path.join(HERE,'driver.py'),'--sp',f'http://localhost:{SP_PORT}',
                      '--proxy',f'http://127.0.0.1:{PROXY_PORT}','--mode',usemode],
                     capture_output=True,text=True,timeout=120)
    open(os.path.join(outdir,'driver.log'),'w').write(d.stdout+d.stderr)
    outcome=[l for l in d.stdout.splitlines() if l.startswith('OUTCOME')]
    time.sleep(1.0); proc.terminate()
    try: proc.wait(10)
    except subprocess.TimeoutExpired: proc.kill()
    res=check(outdir,model); res.update({'rel':rel,'scen':scen,'n':n,'outcome':outcome[-1][:60] if outcome else 'none'})
    return res
def main():
    case=sys.argv[1]; mode=sys.argv[2]           # case folder, attack mode
    affpub,fixpub=sys.argv[3],sys.argv[4]        # pub dirs
    two_idp = mode=='issuer'
    cdir=os.path.join(RUNROOT,case); os.makedirs(cdir,exist_ok=True)
    model=os.path.join(cdir,'model.json'); make_model(model,two_idp)
    summ=[]
    for rel,pub in (('affected',affpub),('fixed',fixpub)):
        assert sp_start(pub,two_idp), f'SP {pub} unhealthy'
        for scen in ('conforming','attack'):
            for n in range(1,6):
                r=run_one(case,rel,pub,scen,n,mode,two_idp,model); summ.append(r)
                print(json.dumps({k:r[k] for k in('rel','scen','n','outcome','codes')}),flush=True)
        sp_stop()
    json.dump(summ,open(os.path.join(cdir,'summary.json'),'w'),indent=1); print('wrote summary')
if __name__=='__main__': main()
