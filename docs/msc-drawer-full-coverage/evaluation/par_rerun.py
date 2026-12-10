"""Rerun of the two PAR Clients of the 40-Client measurement (ASP.NET Core OpenIdConnect, OpenIddict) with M3:
MSC Logger records the pushed authorization request and its request_uri, and MSC Checker checks the authorization
request with the pushed parameters (RFC 9126, Section 4). The harness is ../../msc-drawer-measurement/evaluation/
measure_eval.py, executed unchanged except for: the jar and models of this study (current frontend/msc-logger-2),
the PAR endpoint, labels and request_uri field added to the Phase 1/2 configuration, and every output written under
../par instead of the measurement folders (which are not touched).
Usage: python3 par_rerun.py --run|--check   (same options as measure_eval.py)"""
import hashlib, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
DOCS = os.path.abspath(os.path.join(HERE, '..', '..'))
TOOL = os.path.abspath(os.path.join(DOCS, '..', 'frontend', 'msc-logger-2'))
ME = os.path.join(DOCS, 'msc-drawer-measurement', 'evaluation', 'measure_eval.py')
OUT = os.path.abspath(os.path.join(HERE, '..', 'par'))
PAR = '/realms/msc-study/protocol/openid-connect/ext/par/request'
SLUGS = os.environ.get('PAR_ONLY', 'microsoft-aspnetcore-authentication-open,openiddict-client-aspnetcore')
JAR = os.path.join(TOOL, 'msc-logger-2.jar'); MODEL = os.path.join(TOOL, 'config', 'reference-oidc-code-confidential.json')
os.makedirs(OUT, exist_ok=True)
json.dump({p: hashlib.sha256(open(p, 'rb').read()).hexdigest() for p in (JAR, MODEL, ME)},
          open(os.path.join(OUT, 'components-' + ('run' if '--run' in sys.argv else 'check') + '.json'), 'w'), indent=1)
src = open(ME).read()
subs = [
    ("FROZEN = json.load(open(os.path.join(ROOT, 'frozen', 'FROZEN.json')))", "FROZEN = {'sha256': {}}"),
    ("JAR = os.path.join(ROOT, 'frozen', 'msc-logger-2.jar')", f"JAR = {JAR!r}"),
    ("MODEL = os.path.join(ROOT, 'frozen', 'reference-oidc-code-confidential.json')", f"MODEL = {MODEL!r}"),
    ("    cfg['webapp'] = ''; ", "    cfg['webapp'] = ''; " + (
        f"cfg['endpoints'].append(dict(actor='AS', host='localhost:8080', path={PAR!r}, methods=['POST'])); "
        f"cfg['labels'] += [dict(label='PushedAuthRequest', generic='Request', path={PAR!r}), "
        f"dict(label='PushedAuthResponse', generic='Response', path={PAR!r}, requiredParams=['request_uri'])]; "
        "cfg['metadata'] += ['request_uri', 'response_mode']; "
        # M5: a callback of the form_post response mode is a POST of a form (OAuth 2.0 Form Post Response Mode)
        "[e.update(methods=['GET', 'POST']) for e in cfg['endpoints'] if e['actor'] == 'Client' and e['path'] == '/cb']; ")),
    ("os.path.join(ROOT, 'runs', '_models')", f"os.path.join({OUT!r}, 'runs', '_models')"),
    ("os.path.join(ROOT, 'work'", f"os.path.join({OUT!r}, 'work'"),
    ("os.path.join(ROOT, 'results'", f"os.path.join({OUT!r}, 'results'"),
    ("RUNS = os.path.join(ROOT, 'runs' + ('-' + TAG if TAG else ''))", f"RUNS = os.path.join({OUT!r}, 'runs')"),
]
for a, b in subs:
    assert src.count(a) >= 1, a
    src = src.replace(a, b)
os.makedirs(os.path.join(OUT, 'results'), exist_ok=True)
sys.argv = [ME] + [a for a in sys.argv[1:]] + ['--only', SLUGS]
exec(compile(src, ME, 'exec'), {'__name__': '__main__', '__file__': ME})
