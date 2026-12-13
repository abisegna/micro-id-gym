"""SP-initiated SAML login through the Logger proxy against the Sustainsys SP + mini-IdP.
Usage: driver.py --sp URL --proxy URL --mode bearer|hok|issuer
Prints each hop then: OUTCOME <status> <body[:120]>"""
import re, sys, html, urllib.parse, requests
def opt(n,d=None):
    a=sys.argv; return a[a.index(n)+1] if n in a else d
SP=opt('--sp'); PROXY=opt('--proxy'); MODE=opt('--mode','bearer')
IDP1_ENTITY=opt('--idp1','http://localhost:12581/mini-idp/idp1')
s=requests.Session()
if PROXY: s.proxies={'http':PROXY}
def follow(url,data=None,hops=12):
    r=None
    for _ in range(hops):
        for c in s.cookies: c.secure=False
        r=s.request('POST' if data is not None else 'GET',url,data=data,allow_redirects=False,timeout=30); data=None
        loc=r.headers.get('Location')
        print('  %s %s'%(r.status_code, urllib.parse.urlparse(url).path))
        if not loc: return r,url
        # intercept the redirect to the IdP SSO to apply the attack mode
        nxt=urllib.parse.urljoin(url,loc)
        if '/sso' in nxt and ('SAMLRequest' in nxt):
            pu=urllib.parse.urlparse(nxt); q=urllib.parse.parse_qs(pu.query)
            if MODE=='hok': q['mode']=['hok']
            elif MODE=='issuer': q['as']=['idp2']; q['mode']=['bearer']
            else: q['mode']=['bearer']
            newq=urllib.parse.urlencode({k:v[0] for k,v in q.items()})
            nxt=urllib.parse.urlunparse(pu._replace(query=newq))
        url=nxt
    return r,url
def ffields(body):
    return {m.group(1):html.unescape(m.group(2)) for m in re.finditer(r'<input[^>]*name="([^"]+)"[^>]*value="([^"]*)"',body,re.I)}
# start at protected resource -> challenge -> IdP
r,url=follow(SP+'/Saml2/SignIn?ReturnUrl=%2Floggedin&idp='+urllib.parse.quote(IDP1_ENTITY))
form=ffields(r.text); action=None
m=re.search(r'<form[^>]*action="([^"]+)"',r.text,re.I)
if m: action=html.unescape(m.group(1))
if 'SAMLResponse' not in form:
    print('NO SAMLResponse. body:', re.sub(r'\s+',' ',re.sub(r'<[^>]+>',' ',r.text))[:200]); print('OUTCOME no-response'); sys.exit(2)
app,url=follow(action, {'SAMLResponse':form['SAMLResponse'],'RelayState':form.get('RelayState','')})
print('OUTCOME %s %s'%(app.status_code, re.sub(r'\s+',' ',app.text)[:120]))
