"""D1-D3 of PROTOCOL.md on the re-checked development runs (advisory scenario of each CVE)."""
import json, os
HERE = os.path.dirname(os.path.abspath(__file__))
CASES = [  # CVE, re-check file, scenario, affected, fixed, requirement naming the flaw of the Client, transition it forbids
    ('fastapi-sso CVE-2025-14546', 'fastapi-sso', 'state-forged', '0.18.0', '0.19.0', 'C7', 'T4'),
    ('better-auth CVE-2026-67335', 'better-auth-state-in-cookie', 'state-forged', '1.6.1', '1.6.2', 'C7', 'T4'),
    ('Authlib CVE-2025-68158', 'authlib-login-csrf', 'login-csrf', '1.6.5', '1.6.6', 'C7', 'T4'),
    ('python-social-auth CVE-2026-115910', 'python-social-auth', 'nonce-foreign-valid', '6.1.1', '6.2.0', 'C9', 'T6'),
    ('authentik CVE-2026-94612', 'authentik-saml', 'confusion-foreign-sp', '9100', '9101', 'C8', 'T4'),
]
rows, ok_all = [], True
for cve, f, scen, aff, fix, req, tr in CASES:
    rs = [r for r in json.load(open(os.path.join(HERE, f'recheck-{f}.json'))) if scen in r['run']]
    A = [r for r in rs if aff in r['run']]; F = [r for r in rs if fix in r['run']]
    def hit(r): return [v for v in r['violations'] if v['code'] == 'constraint:' + req]
    d1 = sum(1 for r in A if hit(r)); d2 = sum(1 for r in F if hit(r))
    d3 = sum(1 for r in A if hit(r) and all('observed ' + tr + ' (event ' in v['message'] for v in hit(r)))
    ok = d1 == len(A) > 0 and d2 == 0 and d3 == len(A); ok_all &= ok
    rows.append(f'| {cve} | {scen} | {req} | {d1}/{len(A)} | {d2}/{len(F)} | {d3}/{len(A)} | {"yes" if ok else "NO"} |')
md = ('| CVE | Advisory scenario | Requirement | D1 affected | D2 fixed | D3 event named | Met |\n|---|---|---|---|---|---|---|\n'
      + '\n'.join(rows) + f'\n\nAll five met: {ok_all}\n')
open(os.path.join(HERE, 'd-criteria.md'), 'w').write(md); print(md)
