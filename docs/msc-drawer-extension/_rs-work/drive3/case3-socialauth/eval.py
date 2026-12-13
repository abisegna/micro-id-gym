"""Case 3 (drive3): social-auth-core CVE-2026-57175 (InResponseTo not validated), <5.0.0 -> 5.0.0.
Attack = a SAML Response posted to the ACS whose InResponseTo does NOT match the SP's AuthnRequest ID
(the affected release accepts it; the fixed release rejects it). ** reconstruction built from the fix PR
#1794 / commit 5c72f711 (the upstream fix stores the AuthnRequest id and compares it). 5 conforming + 5
attack per release. Verdict from raw checker-report.json. Uses the PINNED HEAD jar (SHA e81bdc65b3e743f1),
re-verified before every batch (working-tree jar was modified by another agent). Ports proxy 12670, SP 12660, IdP 12650."""
import base64, hashlib, json, os, subprocess, sys, time, urllib.request, urllib.error
HERE = os.path.dirname(os.path.abspath(__file__))
EXT = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
ROOT = os.path.dirname(os.path.dirname(EXT))
TOOL = os.path.join(ROOT, 'frontend', 'msc-logger-2')
SCRATCH = '/private/tmp/claude-501/s/326614501222/scratchpad/drive3'
JAR = os.path.join(SCRATCH, 'msc-logger-2.PINNED.jar')
JAR_SHA = '6ae59d5a414ac8348c3591cae71684d1e5e83a1579dfeccac329b3b60c4c9713'  # HEAD 637b5188
JAVA = os.path.join(subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
DRIVER = os.path.join(HERE, 'driver', 'saml_browser.py')
IMG = 'msc-rs-drive3-socialauth'
IDP_C, SP_C = 'msc-rs-drive3-idp', 'msc-rs-drive3-sp'
P_PROXY, P_SP, P_IDP = 12670, 12660, 12650
IDP_ENTITY = 'urn:msc-rs-drive3:idp'
IDP_SSO = 'http://localhost:%d/sso' % P_IDP
ACS_REAL = 'http://localhost:%d/complete/saml/' % P_SP
SP_ENTITY = 'http://sp.msc-rs-drive3.example/metadata'
ACS_LOGICAL = ACS_REAL

def sha(p): return hashlib.sha256(open(p, 'rb').read()).hexdigest()
def verify_jar():
    assert sha(JAR) == JAR_SHA, 'PINNED jar hash mismatch: ' + sha(JAR)
def wait_http(port, path='/', tries=160):
    for _ in range(tries):
        try: urllib.request.urlopen('http://127.0.0.1:%d%s' % (port, path), timeout=2); return True
        except urllib.error.HTTPError: return True
        except Exception: time.sleep(0.5)
    return False

def der_fp(pem_body):
    der = base64.b64decode(pem_body)
    return hashlib.sha256(der).hexdigest()

def build_model(idp_cert_body):
    m = json.load(open(os.path.join(SCRATCH, 'reference-saml-sso.HEAD.json')))
    for c in m['constraints']:
        if c['id'] == 'S1': c['values'] = [ACS_LOGICAL]
        if c['id'] == 'S20': c['map'] = {IDP_SSO: IDP_ENTITY}
    m['trustedSigners'] = {IDP_ENTITY: [der_fp(idp_cert_body)]}
    d = os.path.join(HERE, 'models'); os.makedirs(d, exist_ok=True)
    p = os.path.join(d, 'reference-saml-sso-fitted.json')
    json.dump(m, open(p, 'w'), indent=1); return p

METADATA = ['SAMLRequest','SAMLResponse','RelayState','SAMLMessage','ID','InResponseTo','Destination',
 'AssertionConsumerServiceURL','ProtocolBinding','Issuer','StatusCode','Assertion','Audience','Recipient',
 'SubjectInResponseTo','ResponseSignature','AssertionSignature','SignedSubjectNameID','username','AssertionCount',
 'IdentityOutsideSignature','ResponseSignatureStatus','AssertionSignatureStatus','ResponseSignatureSigner',
 'AssertionSignatureSigner','ResponseSignatureCovers','AssertionSignatureCovers','AssertionTime']

def logger_config(name):
    return {'protocol':'SAML','sessionId':'rs-'+name,'webapp':'','eventLog':'events.jsonl','keepAnomalous':True,
      'defaultSource':'User-Agent','listeners':{str(P_PROXY):'User-Agent'},
      'endpoints':[
        {'actor':'IdP','host':'localhost:%d'%P_IDP,'path':'/sso','methods':['GET']},
        {'actor':'SP','host':'localhost:%d'%P_SP,'path':'/login','methods':['GET']},
        {'actor':'SP','host':'localhost:%d'%P_SP,'path':'/login/saml/','methods':['GET']},
        {'actor':'SP','host':'localhost:%d'%P_SP,'path':'/complete/saml/','methods':['POST'],'contentTypes':['application/x-www-form-urlencoded']},
        {'actor':'SP','host':'localhost:%d'%P_SP,'path':'/app','methods':['GET']}],
      'labels':[
        {'label':'AuthnRequest','generic':'Request','path':'/sso','requiredParams':['SAMLRequest'],'mandatoryParams':['ID','Issuer']},
        {'label':'SAMLResponse','generic':'Response','path':'/sso','requiredParams':['SAMLResponse']},
        {'label':'ACS','generic':'Request','path':'/complete/saml/','mandatoryParams':['SAMLResponse']},
        {'label':'AppAccess','generic':'Request','path':'/app'},
        {'label':'LoginInit','generic':'Request','path':'/login'},
        {'label':'AuthnRedirect','generic':'Response','path':'/login/saml/','requiredParams':['SAMLRequest']}],
      'metadata':METADATA}

def start_idp():
    subprocess.run(['docker','rm','-f',IDP_C],capture_output=True)
    r=subprocess.run(['docker','run','-d','--rm','--name',IDP_C,'-p','127.0.0.1:%d:%d'%(P_IDP,P_IDP),
        '-e','PORT=%d'%P_IDP,'-e','ACS_REAL=%s'%ACS_REAL,'-e','IDP_ENTITY=%s'%IDP_ENTITY,
        '-e','SP_ENTITY=%s'%SP_ENTITY,'-v','%s:/app/idp.py:ro'%os.path.join(HERE,'harness','idp.py'),
        IMG+':5.0.0','python','idp.py'],
        capture_output=True,text=True); assert r.returncode==0,r.stderr
    assert wait_http(P_IDP,'/idp-cert'),'idp down'

def idp_cert_body():
    o=subprocess.run(['docker','exec',IDP_C,'cat','/app/idp.crt'],capture_output=True,text=True).stdout
    return ''.join(l for l in o.splitlines() if 'CERTIFICATE' not in l)

def start_sp(rel, idp_cert_body):
    subprocess.run(['docker','rm','-f',SP_C],capture_output=True)
    r=subprocess.run(['docker','run','-d','--rm','--name',SP_C,'-p','127.0.0.1:%d:9970'%P_SP,
        '-e','SP_PORT=%d'%P_SP,'-e','IDP_PORT=%d'%P_IDP,'-e','IDP_ENTITY=%s'%IDP_ENTITY,
        '-e','IDP_SSO=%s'%IDP_SSO,'-e','IDP_CERT=%s'%idp_cert_body, IMG+':'+rel],
        capture_output=True,text=True); assert r.returncode==0,r.stderr
    assert wait_http(P_SP,'/app'),'sp down'
def stop_sp(): subprocess.run(['docker','rm','-f',SP_C],capture_output=True)

def start_proxy(d,cfg):
    json.dump(cfg,open(os.path.join(d,'config.json'),'w'),indent=1)
    return subprocess.Popen([JAVA,'-cp',JAR,'eu.fbk.msclogger.StandaloneProxy',os.path.join(d,'config.json')],
        cwd=d,stdout=open(os.path.join(d,'proxy.log'),'w'),stderr=subprocess.STDOUT)

def checker(model,ev,out):
    subprocess.run([JAVA,'-cp',JAR,'eu.fbk.msclogger.conformance.Checker',model,ev,'--json',out],
        check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    rep=json.load(open(out)); rep=rep[0] if isinstance(rep,list) else rep
    json.dump(rep,open(out,'w'),indent=1); return rep
def fails(r): return sorted({c['id'] for c in r.get('constraints',[]) if c.get('status')=='fail'})
def viol(r): return sorted({str(v.get('code')) for v in r.get('violations',[])})

def one_run(model,rundir,name,mode):
    d=os.path.join(rundir,name); os.makedirs(d)
    proxy=start_proxy(d,logger_config(name)); time.sleep(1.5); log=''
    try:
        cmd=[sys.executable,DRIVER,'--proxy','http://127.0.0.1:%d'%P_PROXY,'--sp','http://localhost:%d'%P_SP,
             '--idphost','localhost:%d'%P_IDP,'--login','/login','--app','/app','--mode',mode]
        o=subprocess.run(cmd,capture_output=True,text=True,timeout=180); log=o.stdout+'\n'+o.stderr[-1500:]
        open(os.path.join(d,'browser.log'),'w').write(log)
    finally:
        proxy.terminate(); proxy.wait(timeout=20)
    time.sleep(1)
    rep=checker(model,os.path.join(d,'events.jsonl'),os.path.join(d,'checker-report.json'))
    rep['run']=name; rep['jar_sha']=JAR_SHA; json.dump(rep,open(os.path.join(d,'checker-report.json'),'w'),indent=1)
    oc=[l for l in log.splitlines() if l.startswith('outcome:')]
    print('  %-24s fails=%s viol=%s | %s'%(name,fails(rep),viol(rep),oc[-1][:110] if oc else log.strip()[-110:]),flush=True)

def main():
    rels=sys.argv[1:] or ['4.5.4','5.0.0']
    verify_jar(); print('jar',sha(JAR)[:16],'OK',flush=True)
    for p in (P_PROXY,P_SP,P_IDP):
        busy=subprocess.run(['lsof','-ti','tcp:%d'%p,'-sTCP:LISTEN'],capture_output=True,text=True).stdout.strip()
        assert not busy,'port %d busy'%p
    rundir=os.path.join(HERE,'runs'); os.makedirs(rundir,exist_ok=True)
    try:
        start_idp(); cert=idp_cert_body(); model=build_model(cert)
        for rel in rels:
            verify_jar()
            print('== %s =='%rel,flush=True); start_sp(rel, cert)
            for sc,mode in (('conforming','conforming'),('attack','attack')):
                for n in range(1,6): one_run(model,rundir,'%s-%s-%d'%(rel,sc,n),mode)
            stop_sp()
    finally:
        stop_sp(); subprocess.run(['docker','rm','-f',IDP_C],capture_output=True)
if __name__=='__main__': main()
