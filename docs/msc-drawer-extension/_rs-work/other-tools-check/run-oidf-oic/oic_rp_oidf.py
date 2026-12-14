"""OpenID Foundation conformance suite 5.3.5, RP (Client) plans, on oic 1.2.0 (affected, CVE-2020-26244) and 1.2.1 (fixed).
Runs inside a python:3.9-slim container of the suite's network (see docker-compose.yml); the installed oic release is the
Client under test. One plan per flow, every module of the plan, a new oic Client per module. The script is the
browser stand-in (it follows the suite's authorization endpoint, which has no login page, and hands the redirect to the
Client) and reads the suite's own verdict (/api/info) and log (/api/log). The client secret is random per run and is
not written. Usage: oic_rp_oidf.py <flow: code|id_token> <outdir>"""
import json, os, secrets, sys, time, traceback, urllib.parse
import requests, urllib3
import oic
from oic.oic import Client
from oic.oic.consumer import Consumer
from oic.oic.message import RegistrationResponse, AuthorizationResponse
from oic.utils.authn.client import CLIENT_AUTHN_METHOD

urllib3.disable_warnings()
SUITE = 'https://oidf.localhost:8443/'
FLOW, OUT = sys.argv[1], sys.argv[2]
PLAN = {'code': 'oidcc-client-basic-certification-test-plan', 'id_token': 'oidcc-client-implicit-certification-test-plan'}[FLOW]
VARIANT = {'client_registration': 'static_client', 'request_type': 'plain_http_request'}
CID, SECRET, REDIRECT = 'oic-rp', secrets.token_urlsafe(32), 'https://rp.invalid/cb'
REL = oic.__version__
S = requests.Session(); S.verify = False


def api(method, path, **kw):
    r = S.request(method, SUITE + path, timeout=60, **kw); r.raise_for_status()
    return r.json() if r.content else None


def wait_status(mid, wanted, timeout):
    t0 = time.time(); st = None
    while time.time() - t0 < timeout:
        st = api('GET', 'api/info/' + mid).get('status')
        if st in wanted: return st
        time.sleep(0.5)
    return st


def browser(url):
    """One GET of the authorization endpoint; returns the redirect back to the Client (not followed)."""
    r = S.get(url, allow_redirects=False, timeout=60)
    return r.status_code, r.headers.get('Location', ''), r.text[:300]


def login_code(issuer, hops):
    c = Client(client_authn_method=CLIENT_AUTHN_METHOD, verify_ssl=False)
    c.provider_config(issuer)
    c.store_registration_info(RegistrationResponse(client_id=CID, client_secret=SECRET, redirect_uris=[REDIRECT]))
    state, nonce = secrets.token_urlsafe(12), secrets.token_urlsafe(12)
    req = c.construct_AuthorizationRequest(request_args={'client_id': CID, 'response_type': 'code', 'scope': ['openid', 'profile', 'email'],
                                                         'nonce': nonce, 'redirect_uri': REDIRECT, 'state': state})
    st, loc, body = browser(req.request(c.authorization_endpoint)); hops.append({'authorization': st, 'location': loc.split('?')[0], 'body': body if not loc else ''})
    aresp = c.parse_response(AuthorizationResponse, info=urllib.parse.urlsplit(loc).query, sformat='urlencoded')
    if aresp.get('state') != state: raise Exception('state mismatch')
    tok = c.do_access_token_request(state=state, request_args={'code': aresp['code'], 'redirect_uri': REDIRECT}, authn_method='client_secret_basic')
    if 'id_token' not in tok: raise Exception('token response without a verified id_token: %s' % str(tok)[:200])
    if tok['id_token'].get('nonce') != nonce: raise Exception('nonce mismatch')
    hops.append({'token': 'id_token accepted'})
    ui = c.do_user_info_request(state=state)
    if 'error' in ui: raise Exception('userinfo error: %s' % str(ui)[:200])
    if ui.get('sub') != tok['id_token']['sub']: raise Exception('userinfo sub mismatch')
    hops.append({'userinfo': 'ok'})


def login_id_token(issuer, hops):
    sdb = {}
    c = Consumer(session_db=sdb, consumer_config={'response_type': ['id_token'], 'redirect_uris': [REDIRECT], 'client_id': CID, 'request_method': 'parameter', 'scope': ['openid'], 'authz_page': '/cb'},
                 client_config={'client_id': CID, 'client_authn_method': CLIENT_AUTHN_METHOD, 'verify_ssl': False})
    c.provider_config(issuer)
    c.store_registration_info(RegistrationResponse(client_id=CID, client_secret=SECRET, redirect_uris=[REDIRECT]))
    c.redirect_uris = [REDIRECT]
    sid, url = c.begin(scope='openid', response_type='id_token', use_nonce=True, path='https://rp.invalid')
    st, loc, body = browser(url); hops.append({'authorization': st, 'location': loc.split('#')[0], 'body': body if not loc else ''})
    res = c.parse_authz(query=urllib.parse.urlsplit(loc).fragment)
    idt = res[2] if isinstance(res, tuple) else None
    if idt is None: raise Exception('no id_token in the authorization response: %s' % str(res)[:200])
    hops.append({'authz': 'id_token accepted'})


def run_module(plan_id, module, variant, outdir):
    os.makedirs(outdir, exist_ok=True)
    mid = api('POST', 'api/runner', params={'test': module, 'plan': plan_id, 'variant': json.dumps(variant)})['id']
    if wait_status(mid, {'CONFIGURED', 'WAITING', 'FINISHED'}, 60) == 'CONFIGURED':
        api('POST', 'api/runner/' + mid); wait_status(mid, {'WAITING', 'FINISHED'}, 60)
    issuer = api('GET', 'api/runner/' + mid).get('exposed', {}).get('issuer')
    hops = []; client = 'login completed'
    try: (login_code if FLOW == 'code' else login_id_token)(issuer, hops)
    except Exception as e:
        client = 'login refused: %s: %s' % (type(e).__name__, str(e)[:300]); hops.append({'trace': traceback.format_exc()[-1500:]})
    final = wait_status(mid, {'FINISHED', 'INTERRUPTED'}, 40)
    if final not in ('FINISHED', 'INTERRUPTED'):
        S.delete(SUITE + 'api/runner/' + mid, timeout=60); wait_status(mid, {'FINISHED', 'INTERRUPTED'}, 30)
    info = api('GET', 'api/info/' + mid)
    json.dump(info, open(os.path.join(outdir, 'info.json'), 'w'), indent=1)
    json.dump(api('GET', 'api/log/' + mid), open(os.path.join(outdir, 'log.json'), 'w'), indent=1)
    json.dump({'module_id': mid, 'final_status': final, 'client': client, 'hops': hops}, open(os.path.join(outdir, 'driver.json'), 'w'), indent=1)
    return {'module': module, 'status': info.get('status'), 'result': info.get('result'), 'client': client}


alias = 'oic-%s-%s' % (FLOW.replace('_', ''), REL.replace('.', '-'))
config = {'alias': alias, 'description': 'oic %s, %s' % (REL, PLAN), 'waitTimeoutSeconds': 10,
          'client': {'client_id': CID, 'client_secret': SECRET, 'redirect_uri': REDIRECT}}
for _ in range(90):
    try: api('GET', 'api/plan/available'); break
    except Exception: time.sleep(2)
plan = api('POST', 'api/plan', params={'planName': PLAN, 'variant': json.dumps(VARIANT)}, json=config)
out = os.path.join(OUT, '%s-%s' % (FLOW, REL)); rows = []
for m in plan['modules']:
    name = m['testModule']
    row = run_module(plan['id'], name, m.get('variant', {}), os.path.join(out, name)); rows.append(row); print(REL, FLOW, row, flush=True)
json.dump({'oic': REL, 'plan': PLAN, 'variant': VARIANT, 'plan_id': plan['id'], 'modules': rows}, open(os.path.join(out, 'summary.json'), 'w'), indent=1)
