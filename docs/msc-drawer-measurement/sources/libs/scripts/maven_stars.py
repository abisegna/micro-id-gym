import json,sys,glob,os,urllib.request,urllib.parse,concurrent.futures as cf
os.chdir(sys.argv[1]); T=sys.argv[2]
arts=[]
for f in sorted(glob.glob('mavencentral_*.json')):
    for x in json.load(open(f))['response']['docs']:
        k=x['g']+':'+x['a']
        if k not in [a['ga'] for a in arts]: arts.append(dict(ga=k,latest=x.get('latestVersion'),ts=x.get('timestamp')))
def get(u):
    r=urllib.request.Request(u,headers={'User-Agent':'msc-measure-script'})
    try: return json.load(urllib.request.urlopen(r,timeout=60))
    except Exception as e: return {'error':str(e)}
B='https://api.deps.dev/v3/'
def one(a):
    q=urllib.parse.quote(a['ga'],safe='')
    p=get(B+f'systems/maven/packages/{q}')
    vs=[v for v in p.get('versions',[]) if v.get('isDefault')]
    v=vs[0]['versionKey']['version'] if vs else a['latest']
    d=get(B+f'systems/maven/packages/{q}/versions/{urllib.parse.quote(v,safe="")}')
    rp=[x['projectKey']['id'] for x in d.get('relatedProjects',[]) if x.get('relationType')=='SOURCE_REPO']
    st=None
    if rp:
        pj=get(B+'projects/'+urllib.parse.quote(rp[0],safe='')); st=pj.get('starsCount')
    a.update(default_version=v,published=d.get('publishedAt'),repo=rp[0] if rp else '',stars=st)
    return a
with cf.ThreadPoolExecutor(10) as ex: res=list(ex.map(one,arts))
json.dump(res,open(f'maven_depsdev_stars_{T}.json','w'),indent=0)
res.sort(key=lambda a:-(a['stars'] or -1))
for i,a in enumerate(res[:70],1): print(i,a['ga'],a['stars'],a['repo'],a['default_version'],(a['published'] or '')[:10])
print('no repo:',sum(1 for a in res if not a['repo']),'of',len(res))
