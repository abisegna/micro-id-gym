"""Create alice's open-webui account by completing one OAuth login against Keycloak. Runs inside a container on
msc-bc-net so the names msc-bc-owui and msc-bc-kc3 resolve. Argument: alice's password. Prints the final status."""
import http.cookiejar, re, sys, urllib.parse, urllib.request
PW = sys.argv[1]
OW = 'http://msc-bc-owui:8080'
jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
op.addheaders = [('User-Agent', 'bc-login')]
# 1. start the OAuth login
r = op.open(OW + '/oauth/oidc/login', timeout=30)
html = r.read().decode(errors='replace')
# we are on the Keycloak login page; find the form action
m = re.search(r'<form[^>]+action="([^"]+)"', html)
action = m.group(1).replace('&amp;', '&')
# 2. post credentials
data = urllib.parse.urlencode({'username': 'alice', 'password': PW, 'credentialId': ''}).encode()
req = urllib.request.Request(action, data=data, headers={'Content-Type': 'application/x-www-form-urlencoded'})
r2 = op.open(req, timeout=30)
final = r2.geturl()
body = r2.read().decode(errors='replace')[:200]
print('final url', final)
print('status', r2.status, 'cookies', sorted(c.name for c in jar))
print('body', body)
