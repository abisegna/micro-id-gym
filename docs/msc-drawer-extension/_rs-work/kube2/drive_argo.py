import sys, os, json, subprocess
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_case as rc

release = sys.argv[1]   # affected / fixed
IDP='<WORKDIR>/idp_tool.py'
VENV='<TOK4>/venv/bin/python'
ISSUER='http://oidc-idp.argocd.svc.cluster.local:5556'
HOSTPORT='127.0.0.1:12010'
URL='http://127.0.0.1:12010/api/v1/applications'
PATH_='/api/*'
JWKS=os.path.join(rc.HERE,'jwks.json')
ROOT=os.path.join(rc.HERE,'runs','argo-'+release)
os.makedirs(ROOT,exist_ok=True)
model=rc.write_model(os.path.join(ROOT,'model.json'),'argocd-client',ISSUER,[PATH_])

def mint(aud):
    return subprocess.run([VENV,IDP,'mint',ISSUER,aud,'RS256','0'],capture_output=True,text=True).stdout.strip()

summary=[]
for i in range(1,6):
    tok=mint('argocd-client')  # conforming: correct aud
    outdir=os.path.join(ROOT,'conforming-%d'%i)
    st=rc.run_one(outdir,URL,tok,HOSTPORT,PATH_,JWKS,model)
    rep=json.load(open(os.path.join(outdir,'checker-report.json')))[0]
    r6=next((c['status'] for c in rep.get('constraints',[]) if c['id']=='R6'),'absent')
    codes=[v['code'] for v in rep.get('violations',[])]
    summary.append(('conforming',i,st,r6,codes))
for i in range(1,6):
    tok=mint('wrong-audience-%d'%i)  # attack: foreign aud, valid sig/iss
    outdir=os.path.join(ROOT,'attack-%d'%i)
    st=rc.run_one(outdir,URL,tok,HOSTPORT,PATH_,JWKS,model)
    rep=json.load(open(os.path.join(outdir,'checker-report.json')))[0]
    r6=next((c['status'] for c in rep.get('constraints',[]) if c['id']=='R6'),'absent')
    r1=next((c['status'] for c in rep.get('constraints',[]) if c['id']=='R1'),'absent')
    codes=[v['code'] for v in rep.get('violations',[])]
    summary.append(('attack',i,st,'R6=%s R1=%s'%(r6,r1),codes))
for row in summary: print(row)
json.dump(summary,open(os.path.join(ROOT,'summary.json'),'w'),indent=1)
