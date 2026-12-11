"""Tables for ../IDP-RESULTS.md from the raw outputs in ../idp-results/ (OAuch outcomes.json, suite summary.json).
For each case and tool: the verdicts of the tests closest to the vulnerability on the affected and the fixed release,
and every test whose verdict differs between the two releases. Usage: python make_tables.py > ../idp-results/tables.md"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import compare as C

CASES = [  # id, product, CVE, deployment, affected, fixed, OAuch tests, suite modules
    ('I1', 'Pocket ID', 'CVE-2026-28512', 'PocketID', 'v2.3.0', 'v2.4.0', 'redirect', 'redirect'),
    ('I2', 'Pocket ID', 'CVE-2026-28513', 'PocketID', 'v2.3.0', 'v2.4.0', 'code', 'code'),
    ('I3', 'Pocket ID', 'CVE-2026-55834', 'PocketID', 'v2.8.0', 'v2.9.0', 'redirect', 'redirect'),
    ('I4', 'Tinyauth', 'CVE-2026-32245', 'Tinyauth', 'v5.0.2', 'v5.0.3', 'code', 'code'),
    ('I5', '@node-oauth/oauth2-server', 'CVE-2026-41213', 'NodeOAuth2', '5.2.1', '5.3.0', 'pkce', 'pkce'),
    ('I8', 'Authlib', 'CVE-2026-44681', 'Authlib', '1.6.11', '1.6.12', 'redirect', 'redirect'),
    ('I9', 'Authlib', 'CVE-2026-41479', 'Authlib', '1.6.9', '1.6.10', 'redirect', 'redirect'),
    ('I10', 'Spring Authorization Server', 'CVE-2026-41008', 'Spring', '1.5.7', '1.5.8', 'redirect', 'redirect'),
    ('I11', '@better-auth/oauth-provider', 'GHSA-p2fr-6hmx-4528', 'BetterAuth', '1.6.11', '1.7.0', 'code', 'code'),
    ('I12', 'Authorizer', 'CVE-2026-54072', 'Authorizer', '2.0.1', '2.1.0', 'redirect', 'redirect'),
    ('I13', 'Backstage auth backend', 'CVE-2026-73563', 'Backstage', '1.52.1', '1.53.0', 'redirect', 'redirect'),
    ('I14', 'Medplum', 'CVE-2026-53728', 'Medplum', '5.1.5', '5.1.6', 'redirect', 'redirect'),
    ('I15', 'Authlib', 'CVE-2026-114619', 'Authlib', '1.8.0', '1.9.0', 'idtoken', 'redirect'),
]
OAUCH = {
    'redirect': ['RedirectUriFullyMatchedTest', 'RedirectUriPathMatchedTest', 'RedirectUriConfusionTest', 'InvalidRedirectTest',
                 'AutomaticRedirectInvalidResponseTypeTest', 'AutomaticRedirectInvalidScopeTest', 'IsResponseTypeCheckedTest'],
    'code': ['IsCodeBoundToClientTest', 'MultipleCodeExchangesTest', 'RedirectUriCheckedTest'],
    'pkce': ['IsPkceImplementedTest', 'ShortVerifierTest', 'IsPkceTokenDowngradeDetectedTest', 'MultipleCodeExchangesTest'],
    'idtoken': ['IdTokenFlowSupportedTest', 'IsResponseTypeCheckedTest', 'RedirectUriPathMatchedTest'],
}
SUITE = {
    'redirect': ['oidcc-ensure-registered-redirect-uri', 'oidcc-redirect-uri-query-added', 'oidcc-prompt-none-not-logged-in',
                 'oidcc-response-type-missing', 'oidcc-ensure-request-object-with-redirect-uri'],
    'code': ['oidcc-codereuse', 'oidcc-codereuse-30seconds', 'oidcc-server'],
    'pkce': ['oidcc-server', 'oidcc-ensure-request-with-valid-pkce-succeeds', 'oidcc-codereuse'],
}
short = {'SpecificationFullyImplemented': 'OK', 'SpecificationNotImplemented': 'NOT', 'SpecificationPartiallyImplemented': 'PART',
         'Skipped': 'skip', 'Failed': 'fail', None: '-'}


def load(fn, dep, rel):
    try: return fn(dep, rel)
    except Exception: return None


def oauch_row(dep, a, f, kind):
    A, F = load(C.oauch, dep, a), load(C.oauch, dep, f)
    if A is None or F is None: return 'not run', [], []
    find = lambda D, t: next((v for k, v in D.items() if k.endswith('.' + t)), 'absent')
    rel = [f"{t}: {short.get(find(A, t), find(A, t))} / {short.get(find(F, t), find(F, t))}" for t in OAUCH[kind]]
    diff = [f"{k.split('Tests.')[-1]}: {short.get(A.get(k), A.get(k))} / {short.get(F.get(k), F.get(k))}" for k in sorted(set(A) | set(F)) if A.get(k) != F.get(k)]
    return f'{len(A)}/{len(F)} tests', rel, diff


def suite_row(dep, a, f, kind):
    A, F = load(C.oidf, dep, a), load(C.oidf, dep, f)
    if not A or not F: return 'not run', [], []
    rel = []
    for m in SUITE[kind]:
        for k in sorted(A):
            if k.split('/')[-1].split('#')[0] == m: rel.append(f"{k}: {A.get(k)} / {F.get(k)}")
    diff = [f"{k}: {A.get(k)} / {F.get(k)}" for k in sorted(set(A) | set(F)) if A.get(k) != F.get(k)]
    return f'{len(A)}/{len(F)} modules', rel, diff


if __name__ == '__main__':
    for cid, prod, cve, dep, a, f, ko, ks in CASES:
        print(f'### {cid} {prod} {cve} ({a} affected / {f} fixed)\n')
        for tool, (n, rel, diff) in (('OAuch', oauch_row(dep, a, f, ko)), ('Conformance suite', suite_row(dep, a, f, ks))):
            print(f'- {tool} ({n}); tests closest to the flaw (affected / fixed): ' + ('; '.join(rel) or 'none'))
            print(f'  - differing verdicts: ' + ('; '.join(diff) if diff else 'none'))
        print()
