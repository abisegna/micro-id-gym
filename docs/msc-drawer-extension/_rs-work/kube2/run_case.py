#!/usr/bin/env python3
"""Record a presented-token case through the MSC Logger proxy and run the Checker.
Generic over argo-cd / kiali: give target host:port (through NodePort), the paths, the
expected aud/iss, and a mint() that returns (label, token) for conforming/attack runs.
No secret/token value is written to disk (events hold HMAC tag + claims only)."""
import json, os, socket, subprocess, time, hashlib, urllib.request, urllib.error, sys

HERE = os.path.dirname(os.path.abspath(__file__))
RSJAR = os.path.abspath(os.path.join(HERE, '..', '..', '..', 'tools', 'micro-id-gym',
        'docs', 'msc-drawer-extension', '_rs-work', 'tool', 'msc-logger-2-rs.jar'))
# resolve RSJAR robustly
CAND = '<HOME>/Downloads/MSC-Drawer-paper/tools/micro-id-gym/docs/msc-drawer-extension/_rs-work/tool/msc-logger-2-rs.jar'
RSJAR = CAND
JWKS = os.path.join(HERE, 'jwks.json')
PROXY_PORT = 12020

def java():
    h = subprocess.run(['/usr/libexec/java_home','-v','17'],capture_output=True,text=True).stdout.strip()
    return h + '/bin/java'

def kill_port(port):
    out = subprocess.run(['lsof','-ti','tcp:%d'%port,'-sTCP:LISTEN'],capture_output=True,text=True).stdout
    for pid in out.split():
        subprocess.run(['kill',pid])

def port_ready(port,tries=80,delay=0.3):
    for _ in range(tries):
        try:
            socket.create_connection(('127.0.0.1',port),timeout=1).close(); return True
        except OSError: time.sleep(delay)
    return False

def http_through_proxy(url, token, proxy_port):
    req = urllib.request.Request(url, method='GET')
    if token is not None:
        req.add_header('Authorization','Bearer '+token)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({'http':'http://127.0.0.1:%d'%proxy_port}))
    try:
        with opener.open(req,timeout=30) as r: return r.status
    except urllib.error.HTTPError as e: return e.code
    except Exception as e: return 'ERR:%s'%e

def logger_cfg(outdir, target_hostport, path, jwks_path):
    cfg = {"protocol":"OIDC","sessionId":"kube2","webapp":"","eventLog":"events.jsonl",
      "keepAnomalous":True,"defaultSource":"User-Agent","listeners":{str(PROXY_PORT):"User-Agent"},
      "endpoints":[{"actor":"Client","host":target_hostport,"path":path}],
      "labels":[{"label":"AppAccess","generic":"Request","path":path}],
      "metadata":["error","code","message","WWW-Authenticate"],
      "presentedTokens":{"bearer":True,"cookies":[],"headers":[],"params":[],
                         "actors":["Client"],"jwks":[jwks_path]}}
    p=os.path.join(outdir,'logger-config.json'); json.dump(cfg,open(p,'w'),indent=1); return p

def write_model(path, aud, iss, paths):
    def c(cid,field,**kw): return dict(id=cid,type='presented',field=field,**kw)
    cons=[c('R1','presented_token.aud',values=[aud],multiValued=True,missing='fail'),
          c('R2','presented_token.iss',values=[iss],missing='fail'),
          c('R3','presented_token.time',values=['valid']),
          c('R4','presented_token.alg',**{'not':['none','']},missing='fail'),
          c('R5','presented_token.signature',values=['valid'],notEvaluable=['unverifiable']),
          {'id':'R6','type':'notServedIfViolated','violated':['R1','R2','R3','R4','R5']}]
    m={'name':'argo-cd CVE-2023-22482','transitions':[],
       'presentation':{'to':'Client','required':True,'paths':paths,
                       'servedStatus':'2\\d\\d','deniedFields':['error']},
       'constraints':cons}
    json.dump(m,open(path,'w'),indent=1); return path

def scrub(outdir, tokens):
    for f in os.listdir(outdir):
        p=os.path.join(outdir,f)
        if not os.path.isfile(p): continue
        try: t=open(p).read()
        except Exception: continue
        t2=t
        for tok in tokens:
            if tok and len(tok)>6:
                t2=t2.replace(tok,'redacted:'+hashlib.sha256(tok.encode()).hexdigest()[:12])
        if t2!=t: open(p,'w').write(t2)

def run_one(outdir, target_url, token, target_hostport, path, jwks_path, model_path):
    os.makedirs(outdir,exist_ok=True)
    ev=os.path.join(outdir,'events.jsonl')
    if os.path.exists(ev): os.remove(ev)
    logger_cfg(outdir,target_hostport,path,jwks_path)
    kill_port(PROXY_PORT); time.sleep(0.3)
    proc=subprocess.Popen([java(),'-cp',RSJAR,'eu.fbk.msclogger.StandaloneProxy','logger-config.json'],
          cwd=outdir,stdout=open(os.path.join(outdir,'proxy.log'),'w'),stderr=subprocess.STDOUT)
    port_ready(PROXY_PORT); time.sleep(0.7)
    status=http_through_proxy(target_url, token, PROXY_PORT)
    time.sleep(1.2); proc.terminate()
    try: proc.wait(10)
    except subprocess.TimeoutExpired: proc.kill()
    scrub(outdir,[token] if token else [])
    rel=os.path.relpath(model_path,outdir)
    subprocess.run([java(),'-cp',RSJAR,'eu.fbk.msclogger.conformance.Checker',rel,'events.jsonl',
                    '--json','checker-report.json'],cwd=outdir,
                   capture_output=True,text=True)
    return status

# ---- Kiali POST-form variant ----
import urllib.parse
def http_post_form_through_proxy(url, cookie_hdr, form_fields, proxy_port):
    data = urllib.parse.urlencode(form_fields).encode()
    req = urllib.request.Request(url, data=data, method='POST')
    req.add_header('Content-Type','application/x-www-form-urlencoded')
    if cookie_hdr: req.add_header('Cookie', cookie_hdr)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({'http':'http://127.0.0.1:%d'%proxy_port}))
    try:
        with opener.open(req,timeout=30) as r: return r.status
    except urllib.error.HTTPError as e: return e.code
    except Exception as e: return 'ERR:%s'%e

def logger_cfg_kiali(outdir, target_hostport, path, jwks_path):
    cfg = {"protocol":"OIDC","sessionId":"kube2","webapp":"","eventLog":"events.jsonl",
      "keepAnomalous":True,"defaultSource":"User-Agent","listeners":{str(PROXY_PORT):"User-Agent"},
      "endpoints":[{"actor":"Client","host":target_hostport,"path":path}],
      "labels":[{"label":"AppAccess","generic":"Request","path":path}],
      "metadata":["error","code","message","WWW-Authenticate"],
      "presentedTokens":{"bearer":False,"cookies":[],"headers":[],"params":["id_token"],
                         "actors":["Client"],"jwks":[jwks_path]}}
    p=os.path.join(outdir,'logger-config.json'); json.dump(cfg,open(p,'w'),indent=1); return p

def run_one_kiali(outdir, target_url, token, nonce_cookie, state, target_hostport, path, jwks_path, model_path):
    os.makedirs(outdir,exist_ok=True)
    ev=os.path.join(outdir,'events.jsonl')
    if os.path.exists(ev): os.remove(ev)
    logger_cfg_kiali(outdir,target_hostport,path,jwks_path)
    kill_port(PROXY_PORT); time.sleep(0.3)
    proc=subprocess.Popen([java(),'-cp',RSJAR,'eu.fbk.msclogger.StandaloneProxy','logger-config.json'],
          cwd=outdir,stdout=open(os.path.join(outdir,'proxy.log'),'w'),stderr=subprocess.STDOUT)
    port_ready(PROXY_PORT); time.sleep(0.7)
    status=http_post_form_through_proxy(target_url,'kiali-token-openid-nonce=%s'%nonce_cookie,
                                        {'id_token':token,'state':state},PROXY_PORT)
    time.sleep(1.2); proc.terminate()
    try: proc.wait(10)
    except subprocess.TimeoutExpired: proc.kill()
    scrub(outdir,[token])
    rel=os.path.relpath(model_path,outdir)
    subprocess.run([java(),'-cp',RSJAR,'eu.fbk.msclogger.conformance.Checker',rel,'events.jsonl',
                    '--json','checker-report.json'],cwd=outdir,capture_output=True,text=True)
    return status

def write_model_kiali(path, aud, iss, paths):
    def c(cid,field,**kw): return dict(id=cid,type='presented',field=field,**kw)
    cons=[c('R1','presented_token.aud',values=[aud],multiValued=True,missing='fail'),
          c('R2','presented_token.iss',values=[iss],missing='fail'),
          c('R3','presented_token.time',values=['valid']),
          c('R4','presented_token.alg',**{'not':['none','']},missing='fail'),
          c('R5','presented_token.signature',values=['valid'],notEvaluable=['unverifiable']),
          {'id':'R6','type':'notServedIfViolated','violated':['R1','R2','R3','R4','R5']}]
    m={'name':'kiali CVE-2021-20278','transitions':[],
       'presentation':{'to':'Client','required':True,'paths':paths,
                       'servedStatus':'2\\d\\d','deniedFields':['error']},
       'constraints':cons}
    json.dump(m,open(path,'w'),indent=1); return path
