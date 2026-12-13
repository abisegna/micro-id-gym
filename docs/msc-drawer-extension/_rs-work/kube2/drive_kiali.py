import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_case as rc
import kiali_tool as kt

release=sys.argv[1]
HOSTPORT='127.0.0.1:12011'
URL='http://127.0.0.1:12011/api/authenticate'
PATH_='/api/*'
JWKS=os.path.join(rc.HERE,'jwks.json')
ROOT=os.path.join(rc.HERE,'runs','kiali-'+release)
os.makedirs(ROOT,exist_ok=True)
model=rc.write_model_kiali(os.path.join(ROOT,'model.json'),kt.CLIENT,kt.ISSUER,[PATH_])

def do(variant,label,i):
    V,state,tok=kt.craft(variant)
    outdir=os.path.join(ROOT,'%s-%d'%(label,i))
    st=rc.run_one_kiali(outdir,URL,tok,V,state,HOSTPORT,PATH_,JWKS,model)
    rep=json.load(open(os.path.join(outdir,'checker-report.json')))[0]
    sts={c['id']:c['status'] for c in rep.get('constraints',[])}
    codes=[v['code'] for v in rep.get('violations',[])]
    return (label,i,st,sts,codes)

summary=[]
for i in range(1,6): summary.append(do('conforming','conforming',i))
for i in range(1,6): summary.append(do('attack-badsig','attack',i))
for row in summary: print(row)
json.dump(summary,open(os.path.join(ROOT,'summary.json'),'w'),indent=1)
