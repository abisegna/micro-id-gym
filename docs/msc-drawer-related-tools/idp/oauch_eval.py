"""OAuch on the affected and the fixed release of each IdP-side case (see ../IDP-RESULTS.md).
Usage: python oauch_eval.py <deployment> <release> [...]   (deployment = class name in deployments.py)
One OAuch site per release (same settings on both releases), one full test run; raw outputs in
../idp-results/oauch/<deployment>-<release>/."""
import json, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import deployments as D
import oauch_driver as O

OUT = os.path.join(D.HERE, '..', 'idp-results', 'oauch')


def site_settings(dep):
    e = dep.endpoints()
    s = {'AuthorizationUri': e['authorization_endpoint'], 'TokenUri': e['token_endpoint'],
         'DefaultClient': dep.client, 'AlternativeClient': getattr(dep, 'alt', None) or {}}
    if e.get('jwks_uri'): s['JwksUri'] = e['jwks_uri']
    if e.get('metadata'): s['MetadataUri'] = e['metadata']
    if e.get('userinfo_endpoint'): s['TestUri'] = e['userinfo_endpoint']
    if e.get('revocation_endpoint'): s['RevocationUri'] = e['revocation_endpoint']
    if dep.kind == 'oidc': s['OpenIdIssuer'] = e['issuer']
    s.update(getattr(dep, 'oauch_extra', {}))
    return s


def run_one(name, rel):
    dep = getattr(D, name)(rel)
    d = os.path.join(OUT, f'{name}-{rel}' + os.environ.get('OAUCH_TAG', '')); os.makedirs(d, exist_ok=True)   # OAUCH_TAG=-rep2: a repetition
    cb = getattr(dep, 'oauch_callback', O.CALLBACK)
    dep.up(d, [cb] + getattr(dep, 'extra_redirects', []))
    try:
        s = site_settings(dep); s['CallbackUri'] = cb
        sid = O.create_site(f'{name}-{rel}'.replace('.', '_')[:20], s)
        json.dump({'site_id': sid, 'settings': s}, open(os.path.join(d, 'site.json'), 'w'), indent=1)
        fin, res = O.run(sid, d, prelogin=dep.prelogin_playwright, popup_handler=dep.popup,
                         extra_headers=getattr(dep, 'extra_headers', lambda: None)(), callback=cb)
    finally:
        dep.down()
    print(name, rel, 'finished' if fin else 'NOT finished', len(res), 'tests', flush=True)
    return res


if __name__ == '__main__':
    a = sys.argv[1:]
    for rel in a[1:]:
        run_one(a[0], rel)
