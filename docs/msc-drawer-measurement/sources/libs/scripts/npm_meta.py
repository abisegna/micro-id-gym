import json,sys,glob,urllib.request,concurrent.futures as cf,re,os
os.chdir(sys.argv[1]); T=sys.argv[2]; N=int(sys.argv[3])
dl=json.load(open(sorted(glob.glob('npm_downloads_last-month_*.json'))[-1]))
rows=sorted([(v.get('downloads',-1) if v else -1,k) for k,v in dl.items()],reverse=True)[:N]
def get(n):
    r=urllib.request.Request('https://registry.npmjs.org/'+n.replace('/','%2F'),headers={'User-Agent':'msc-measure-script'})
    try: return json.load(urllib.request.urlopen(r,timeout=60))
    except Exception as e: return {'error':str(e)}
with cf.ThreadPoolExecutor(8) as ex: metas=list(ex.map(lambda r:get(r[1]),rows))
out={}
for (d,n),m in zip(rows,metas):
    lt=m.get('dist-tags',{}).get('latest','')
    v=m.get('versions',{}).get(lt,{})
    rep=m.get('repository',{}); rep=rep.get('url','') if isinstance(rep,dict) else rep
    out[n]=dict(downloads=d,latest=lt,date=m.get('time',{}).get(lt,'')[:10],dep=v.get('deprecated',''),repo=rep,desc=(m.get('description') or '')[:100],readme=m.get('readme','')[:20000])
json.dump(out,open(f'npm_meta_top{N}_{T}.json','w'))
for i,(n,o) in enumerate(out.items(),1): print(i,n,o['downloads'],o['latest'],o['date'],'DEP:'+o['dep'][:60] if o['dep'] else '',o['repo'],'|',o['desc'])
