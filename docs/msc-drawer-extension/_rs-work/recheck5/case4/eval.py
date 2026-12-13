"""Case 4 recheck: pysaml2 CVE-2021-21238 (schema validation of the signed node), 6.4.1 -> 6.5.0.
Attack vector = the fix-commit regression PoC fixture tests/xsw/signed-xsw-assertion-in-assertion-first-sig.xml
(github.com/IdentityPython/pysaml2 @ v6.5.0). Replayed through an own pysaml2 IdP (conforming) / injected
by the driver (attack), all through the reference MSC Logger proxy. Shipped reference-saml-sso.json, values
fitted only (S1, S20 map, trustedSigners). 5 conforming + 5 attack per release. Verdict from raw checker-report.json.
Ports: proxy 12103 (User-Agent), SP 12100, IdP 12102."""
import base64, hashlib, json, os, subprocess, sys, time, urllib.request, urllib.error
HERE = os.path.dirname(os.path.abspath(__file__))
EXT = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
ROOT = os.path.dirname(os.path.dirname(EXT))
TOOL = os.path.join(ROOT, 'frontend', 'msc-logger-2')
JAR = os.path.join(TOOL, 'msc-logger-2.jar')
JAVA = os.path.join(subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
DRIVER = os.path.join(HERE, 'driver', 'saml_browser.py')
FIXTURE = os.environ['FIXTURE']
IMG = 'msc-rs-recheck5-pysaml2'
IDP_C, SP_C = 'msc-rs-recheck5-idp', 'msc-rs-recheck5-sp'
P_PROXY, P_SP, P_IDP = 12103, 12100, 12102
ACS_LOGICAL = 'https://example.org/acs/post'
IDP_SSO = 'http://localhost:%d/sso' % P_IDP
IDP_ENTITY = 'urn:mace:example.com:saml:roland:idp'
# SHA-256 of the DER of the pysaml2 test signing cert (tests/test.pem = cert embedded in the PoC fixtures)
IDP_CERT_FP = os.environ['IDP_CERT_FP']

def sha(p): return hashlib.sha256(open(p, 'rb').read()).hexdigest()
def wait_http(port, path='/', tries=120):
    for _ in range(tries):
        try: urllib.request.urlopen('http://127.0.0.1:%d%s' % (port, path), timeout=2); return True
        except urllib.error.HTTPError: return True
        except Exception: time.sleep(0.5)
    return False

def build_model():
    m = json.load(open(os.path.join(TOOL, 'config', 'reference-saml-sso.json')))
    for c in m['constraints']:
        if c['id'] == 'S1': c['values'] = [ACS_LOGICAL]
        if c['id'] == 'S20': c['map'] = {IDP_SSO: IDP_ENTITY}
    m['trustedSigners'] = {IDP_ENTITY: [IDP_CERT_FP]}
    d = os.path.join(HERE, 'models'); os.makedirs(d, exist_ok=True)
    p = os.path.join(d, 'reference-saml-sso-fitted.json')
    json.dump(m, open(p, 'w'), indent=1); return p

METADATA = ['SAMLRequest','SAMLResponse','RelayState','SAMLMessage','ID','InResponseTo','Destination',
 'AssertionConsumerServiceURL','ProtocolBinding','Issuer','StatusCode','Assertion','Audience','Recipient',
 'SubjectInResponseTo','ResponseSignature','AssertionSignature','SignedSubjectNameID','username','AssertionCount',
 'IdentityOutsideSignature','ResponseSignatureStatus','AssertionSignatureStatus','ResponseSignatureSigner',
 'AssertionSignatureSigner','ResponseSignatureCovers','AssertionSignatureCovers']

def logger_config(name):
    return {'protocol':'SAML','sessionId':'rs-'+name,'webapp':'','eventLog':'events.jsonl','keepAnomalous':True,
      'defaultSource':'User-Agent','listeners':{str(P_PROXY):'User-Agent'},
      'endpoints':[
        {'actor':'IdP','host':'localhost:%d'%P_IDP,'path':'/sso','methods':['GET']},
        {'actor':'SP','host':'localhost:%d'%P_SP,'path':'/login','methods':['GET']},
        {'actor':'SP','host':'localhost:%d'%P_SP,'path':'/acs','methods':['POST'],'contentTypes':['application/x-www-form-urlencoded']},
        {'actor':'SP','host':'localhost:%d'%P_SP,'path':'/app','methods':['GET']}],
      'labels':[
        {'label':'AuthnRequest','generic':'Request','path':'/sso','requiredParams':['SAMLRequest'],'mandatoryParams':['ID','Issuer']},
        {'label':'SAMLResponse','generic':'Response','path':'/sso','requiredParams':['SAMLResponse']},
        {'label':'ACS','generic':'Request','path':'/acs','mandatoryParams':['SAMLResponse']},
        {'label':'AppAccess','generic':'Request','path':'/app'},
        {'label':'LoginInit','generic':'Request','path':'/login'},
        {'label':'AuthnRedirect','generic':'Response','path':'/login','requiredParams':['SAMLRequest']}],
      'metadata':METADATA}

def start_idp():
    subprocess.run(['docker','rm','-f',IDP_C],capture_output=True)
    r=subprocess.run(['docker','run','-d','--rm','--name',IDP_C,'-p','127.0.0.1:%d:%d'%(P_IDP,P_IDP),
        '-e','PORT=%d'%P_IDP,'-e','ACS_REAL=http://localhost:%d/acs'%P_SP, IMG+':6.5.0','python','idp.py'],
        capture_output=True,text=True); assert r.returncode==0,r.stderr
    assert wait_http(P_IDP,'/idp-cert'),'idp down'

def start_sp(rel):
    subprocess.run(['docker','rm','-f',SP_C],capture_output=True)
    r=subprocess.run(['docker','run','-d','--rm','--name',SP_C,'-p','127.0.0.1:%d:9964'%P_SP, IMG+':'+rel],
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

def one_run(model,rundir,name,tf):
    d=os.path.join(rundir,name); os.makedirs(d)
    proxy=start_proxy(d,logger_config(name)); time.sleep(1.5); log=''
    try:
        cmd=[sys.executable,DRIVER,'--proxy','http://127.0.0.1:%d'%P_PROXY,'--sp','http://localhost:%d'%P_SP,
             '--login','/login','--acs','/acs','--app','/app','--transform',tf,'--fixture',FIXTURE]
        o=subprocess.run(cmd,capture_output=True,text=True,timeout=180); log=o.stdout+'\n'+o.stderr[-1500:]
        open(os.path.join(d,'browser.log'),'w').write(log)
    finally:
        proxy.terminate(); proxy.wait(timeout=20)
    time.sleep(1)
    rep=checker(model,os.path.join(d,'events.jsonl'),os.path.join(d,'checker-report.json'))
    rep['run']=name; json.dump(rep,open(os.path.join(d,'checker-report.json'),'w'),indent=1)
    oc=[l for l in log.splitlines() if l.startswith('outcome:')]
    print('  %-26s fails=%s viol=%s | %s'%(name,fails(rep),viol(rep),oc[-1][:100] if oc else log.strip()[-100:]),flush=True)

def main():
    rels=sys.argv[1:] or ['6.4.1','6.5.0']
    print('jar',sha(JAR)[:16],flush=True)
    for p in (P_PROXY,P_SP,P_IDP):
        busy=subprocess.run(['lsof','-ti','tcp:%d'%p,'-sTCP:LISTEN'],capture_output=True,text=True).stdout.strip()
        assert not busy,'port %d busy'%p
    rundir=os.path.join(HERE,'runs'); os.makedirs(rundir,exist_ok=True)
    model=build_model()
    try:
        start_idp()
        for rel in rels:
            print('== %s =='%rel,flush=True); start_sp(rel)
            for sc,tf in (('conforming','none'),('attack','xsw')):
                for n in range(1,6): one_run(model,rundir,'%s-%s-%d'%(rel,sc,n),tf)
            stop_sp()
    finally:
        stop_sp(); subprocess.run(['docker','rm','-f',IDP_C],capture_output=True)
if __name__=='__main__': main()
