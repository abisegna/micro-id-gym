import json,sys,glob,re,urllib.request,concurrent.futures as cf,os
os.chdir(sys.argv[1]); T=sys.argv[2]
d=json.load(open(sorted(glob.glob('pypi_top_*.json'))[-1]))
r=re.compile(r'oauth|oidc|openid|authlib|social-auth|sso')
rows=[(i+1,x['project'],x['download_count']) for i,x in enumerate(d['rows']) if r.search(x['project'])]
def get(n):
    q=urllib.request.Request(f'https://pypi.org/pypi/{n}/json',headers={'User-Agent':'msc-measure-script'})
    try: return json.load(urllib.request.urlopen(q,timeout=60))
    except Exception as e: return {'error':str(e)}
with cf.ThreadPoolExecutor(8) as ex: ms=list(ex.map(lambda x:get(x[1]),rows))
out={}
for (rk,n,dc),m in zip(rows,ms):
    info=m.get('info',{}); rel=m.get('releases',{})
    v=info.get('version','')
    date=min([f['upload_time'] for f in rel.get(v,[])] or [''])[:10]
    out[n]=dict(top_rank=rk,downloads_30d=dc,latest=v,date=date,summary=info.get('summary'),urls=info.get('project_urls') or {},home=info.get('home_page'),classifiers=[c for c in info.get('classifiers',[]) if 'Status' in c],desc=(info.get('description') or '')[:15000],yanked=info.get('yanked'))
json.dump(out,open(f'pypi_meta_{T}.json','w'))
for n,o in out.items(): print(o['top_rank'],n,o['downloads_30d'],o['latest'],o['date'],o['classifiers'],'|',(o['summary'] or '')[:90],'|',list(o['urls'].values())[:2])
