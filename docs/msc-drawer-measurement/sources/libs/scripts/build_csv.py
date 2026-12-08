import json,glob,csv,re,sys,os
S=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0,S)
import decisions as D
RAW=os.path.join(S,'..','raw'); OUT=os.path.join(S,'..','libs-screened.csv')
L=lambda p: json.load(open(sorted(glob.glob(os.path.join(RAW,p)))[-1]))
V=L('versions_misc_*.json')
rows=[]
RO={'mozilla-django-oidc':'https://github.com/mozilla/mozilla-django-oidc','Microsoft.AspNetCore.Authentication.OpenIdConnect':'https://github.com/dotnet/aspnetcore','Microsoft.AspNetCore.Authentication.OAuth':'https://github.com/dotnet/aspnetcore','OpenIddict.Client.AspNetCore':'https://github.com/openiddict/openiddict-core','OpenIddict.Client.Owin':'https://github.com/openiddict/openiddict-core','Volo.Abp.AspNetCore.Authentication.OpenIdConnect':'https://github.com/abpframework/abp'}
def emit(eco,lang,ranked,dec,metric,info):
    names=[n for n,_ in ranked]
    last=max(names.index(k) for k in dec)  # screen up to last decided
    for i,(n,val) in enumerate(ranked[:last+1],1):
        if n not in dec: raise SystemExit(f'missing decision {eco} {n}')
        d,reason=dec[n][0],dec[n][1]
        ver,date,repo,ev=info(n)
        repo=RO.get(n,repo)
        if d=='ELIGIBLE': reason=f'{reason} [{D.DISC[n]}]'
        else: ver=date=''
        rows.append([eco,lang,i,n,metric,val,d,reason,ev,ver,date,repo])
    assert all(k in names[:last+1] for k in dec)
# PyPI
top=L('pypi_top_*.json'); rx=re.compile(r'oauth|oidc|openid|authlib|social-auth|sso')
pr=[(x['project'],x['download_count']) for x in top['rows'] if rx.search(x['project'])]
pm=L('pypi_meta_*.json')
def pinfo(n):
    m=pm[n]; urls=list(m['urls'].values())
    repo=next((u for u in urls if 'github.com' in u or 'gitlab' in u),urls[0] if urls else '')
    return m['latest'],m['date'],repo,f'https://pypi.org/project/{n}/'
emit('PyPI','Python',pr,D.P,'downloads_30d (hugovk top-pypi-packages, data 2026-12-01)',pinfo)
# npm
dl=L('npm_downloads_last-month_*.json'); nm=L('npm_meta_top170_*.json')
nr=sorted([(k,(v or {}).get('downloads',-1)) for k,v in dl.items()],key=lambda x:(-x[1],x[0]))
def ninfo(n):
    m=nm[n]; r=re.sub(r'^git\+|\.git$|^git://','',m['repo']).replace('ssh://git@','https://'); r=r if r.startswith('http') else ('https://'+r if r else '')
    ev={'oauth4webapi':'https://github.com/panva/oauth4webapi/blob/main/examples/oidc.ts','client-oauth2':'https://github.com/mulesoft-labs/js-client-oauth2'}.get(n,f'https://www.npmjs.com/package/{n}')
    return m['latest'],m['date'],r,ev
emit('npm','JavaScript/TypeScript',nr,D.N,'downloads_last_month (api.npmjs.org)',ninfo)
# Go
gr=[(r['pkg'],r['imported_by']) for r in json.load(open(os.path.join(S,'..','go_union_ranked.json')))]
gmod={'github.com/dghubble/gologin/v2':'github.com/dghubble/gologin/v2','github.com/go-pkgz/auth/provider':'github.com/go-pkgz/auth','github.com/goincremental/negroni-oauth2':'github.com/goincremental/negroni-oauth2','github.com/gobuild/oauth2':'github.com/gobuild/oauth2'}
def ginfo(n):
    if n in gmod: v,d=V[gmod[n]]; return v,d,'https://'+'/'.join(gmod[n].split('/')[:3]),f'https://pkg.go.dev/{n}'
    return '','','',f'https://pkg.go.dev/{n}'
emit('Go','Go',gr,D.G,'imported_by (pkg.go.dev search union: oauth2 oidc | oidc | oauth2 | openid connect)',ginfo)
# Maven
mr=L('maven_depsdev_stars_*.json'); mr.sort(key=lambda a:(-(a['stars'] if a['stars'] is not None else -1),a['ga']))
mi={a['ga']:a for a in mr}
def minfo(n):
    a=mi[n]; v,d=a['default_version'],(a['published'] or '')[:10]
    if n in V: v,d=V[n]
    g,ar=n.split(':'); return v,d,('https://'+a['repo'] if a['repo'] else ''),f'https://central.sonatype.com/artifact/{g}/{ar}'
emit('Maven Central','Java',[(a['ga'],a['stars'] if a['stars'] is not None else '') for a in mr],D.M,'github_stars of source repo via deps.dev (SUBSTITUTE: mvnrepository Used-By unreadable)',minfo)
# NuGet
nu={}
for f in glob.glob(os.path.join(RAW,'nuget_*.json')):
    for p in json.load(open(f))['data']: nu[p['id']]=p
ur=sorted([(k,p['totalDownloads']) for k,p in nu.items()],key=lambda x:(-x[1],x[0]))
def uinfo(n):
    p=nu[n]; v,d=(V[n][0],V[n][1]) if n in V else ('','')
    return v,d,p.get('projectUrl',''),f'https://www.nuget.org/packages/{n}'
emit('NuGet','.NET (C#)',ur,D.U,'totalDownloads (azuresearch NuGet query)',uinfo)
# Packagist
pk={}
for f in glob.glob(os.path.join(RAW,'packagist_*_20*.json')):
    d=json.load(open(f))
    if 'results' in d:
        for p in d['results']: pk[p['name']]=p
kr=sorted([(k,p['downloads']) for k,p in pk.items()],key=lambda x:(-x[1],x[0]))
extra={'drenso/symfony-oidc-bundle':('v4.6.0','2026-11-23'),'facile-it/php-openid-client':('1.1.1','2026-12-02')}
def kinfo(n):
    v,d=(V[n][0],V[n][1]) if n in V else extra.get(n,('',''))
    return v,d,pk[n].get('repository',''),f'https://packagist.org/packages/{n}'
emit('Packagist','PHP',kr,D.K,'downloads (packagist search, total)',kinfo)
# RubyGems
rg={}
for f in glob.glob(os.path.join(RAW,'rubygems_*.json')):
    for p in json.load(open(f)): rg[p['name']]=p
rr=sorted([(k,p['downloads']) for k,p in rg.items()],key=lambda x:(-x[1],x[0]))
rrepo={'omniauth-oauth2-generic':'https://github.com/omniauth/omniauth-oauth2-generic','openid_connect_client':'https://github.com/LabGCBA/openid-connect-ruby','gitlab-omniauth-openid-connect':'https://gitlab.com/gitlab-org/gitlab-omniauth-openid-connect','omniauth-openid-reconnect':'https://github.com/thinkthroughmath/omniauth-openid-reconnect','omniauth_openid_connect':'https://github.com/omniauth/omniauth_openid_connect','omniauth_oidc':'https://github.com/msuliq/omniauth_oidc'}
def rinfo(n):
    p=rg[n]; v,d=(V[n][0],V[n][1]) if n in V else ('','')
    return v,d,rrepo.get(n,p.get('source_code_uri') or p.get('homepage_uri') or ''),f'https://rubygems.org/gems/{n}'
emit('RubyGems','Ruby',rr,D.R,'downloads (rubygems search, total)',rinfo)
with open(OUT,'w',newline='') as f:
    w=csv.writer(f); w.writerow('ecosystem,language,rank,package,metric,metric_value,decision,reason,evidence_url,latest_version,version_date,repo'.split(',')); w.writerows(rows)
from collections import Counter
c=Counter((r[0],r[6]) for r in rows)
for e in ['PyPI','npm','Go','Maven Central','NuGet','Packagist','RubyGems']:
    print(e,{k:c[(e,k)] for k in ['ELIGIBLE','X1','X2','X3','X4','X5'] if c[(e,k)]}, sum(c[(e,k)] for k in ['ELIGIBLE','X1','X2','X3','X4','X5']))
for r in rows:
    if r[6]=='ELIGIBLE': print(r[0],r[2],r[3],r[5],r[9],r[10],r[11])
