"""Per-advisory table of RESULTS-all.md, counted from runs/*/*/run.json (every attempt, minus the attempts that
make_tables.py excludes). Usage: python3 make_tables_all.py > tables-all.md

For each advisory: the attack scenario(s) of the advisory and, per tool, the tool's action on the affected and on the fixed
release (BLOCKED / answered 418 / allowed / not active), the outcome of the Client, and whether the action differs.
The action function and the exclusions are those of make_tables.py (imported by copy, not by import, because that file
prints its tables when loaded)."""
import glob, json, os, re

HERE = os.path.dirname(os.path.abspath(__file__))
runs = [json.load(open(f)) for f in sorted(glob.glob(os.path.join(HERE, 'runs', '*', '*', 'run.json')))]

# advisory label, case, affected / fixed release, attack scenario(s) of the advisory
ADV = [
    ('CVE-2025-14546 fastapi-sso (state)', 'fastapi-sso', ('0.18.0', '0.19.0'), ['state-forged', 'state-removed', 'login-csrf']),
    ('CVE-2025-68158 Authlib (login CSRF, state)', 'authlib-csrf', ('1.6.5', '1.6.6'), ['login-csrf']),
    ('CVE-2026-67335 better-auth (state)', 'better-auth', ('1.6.1', '1.6.2'), ['state-forged', 'login-csrf']),
    ('CVE-2026-115910 python-social-auth (nonce)', 'social-auth', ('6.1.1', '6.2.0'), ['code-injected']),
    ('GHSA fastapi-users (login CSRF)', 'fastapi-users', ('15.0.1', '15.0.2'), ['login-csrf']),
    ('GHSA-jj8c-mmj3-mmgv Authlib cache (state not bound to session)', 'authlib-cache', ('1.6.10', '1.6.11'), ['login-csrf']),
    ('GHSA-3gx8-q682-38mx roadiz/openid (nonce)', 'roadiz', ('2.7.17', '2.7.18'), ['code-injected']),
    ('GHSA-5w6h-pjw6-wvc6 Airflow Keycloak provider (login CSRF)', 'airflow-keycloak', ('0.6.0', '0.7.0'), ['login-csrf']),
    ('GHSA-wg9x-qfgw-pxhj Feathers (forged profile at callback)', 'feathers', ('5.0.41', '5.0.42'), ['forged-profile']),
    ('GHSA-c5mf-xmp2-59rc Authlib nonce_supported (code flow)', 'authlib-nonce', ('1.8.0', '1.9.0'), ['code-injected']),
    ('GHSA-xv7q-fvmc-jx96 Vikunja (email fallback)', 'vikunja', ('2.3.0', '2.4.0'), ['email-fallback']),
    ('GHSA-x445-f3h2-j279 next-auth (cross-provider mix-up)', 'nextauth', ('4.24.14', '4.24.15'), ['mixup']),
]
TOOLS = ['wpse', 'bulwark-sw', 'none']


def excluded(r):
    """Attempts that are not measurements of the tool (as make_tables.py; the Chromium 120 and set-up failures)."""
    t, n = r['run'].split('/'); k = int(n.rsplit('-', 1)[1])
    if t == 'none' and n == 'fastapi-sso-0.18.0-conforming-1': return True
    if t == 'bulwark-idp': return True
    if t == 'none-idp': return True
    return False


def action(r):
    t = r['run'].split('/')[0]
    if t == 'wpse':
        b = r['tool_blocking_lines']
        if not b: return 'allowed'
        return 'BLOCKED callback' + (' (integrity check on state failed)' if any('Integrity check failed' in l for l in b) else ' (no transition for this message)')
    if t == 'bulwark-sw':
        if not r['tool_blocking_lines']: return 'allowed' if r['scenario'] != 'login-csrf-cold' else 'not active (service worker not installed)'
        return 'answered 418 "match error!" ' + ('after the Client\'s answer' if r['callback_reached_client'] else 'without forwarding the callback')
    return 'no monitor'


def outcome(r):
    p = (r.get('final_page') or 'no page')
    p = re.sub(r'<jwt:\w+>', '<jwt>', p)
    for a, b in (('localhost is blocked', 'page blocked by the extension'), ('Error match error!', 'monitor error page'),
                 ('This page isn', 'no response (HTTP 500)'), ('This site can', 'no response (connection refused)')):
        if p.startswith(a): p = b
    return p[:70] + f"; token requests at IdP: {len(r['idp_code_to_token']) if isinstance(r.get('idp_code_to_token'), list) else '?'}"


def cell(rs, f):
    if not rs: return 'not run'
    return ' / '.join(f'{v} ({sum(1 for r in rs if f(r) == v)}/{len(rs)})' for v in sorted({f(r) for r in rs}))


def rows(label, case, a, f, scs):
    for tool in TOOLS:
        for sc in scs:
            A = [r for r in runs if r['run'].startswith(tool + '/') and r['case'] == case and r['release'] == a and r['scenario'] == sc and not excluded(r)]
            F = [r for r in runs if r['run'].startswith(tool + '/') and r['case'] == case and r['release'] == f and r['scenario'] == sc and not excluded(r)]
            sa, sf = {action(r) for r in A}, {action(r) for r in F}
            d = 'not run' if not A and not F else ('no' if sa == sf else ('yes' if not (sa & sf) else 'not consistently'))
            print(f'| {label} | {case} {a} / {f} | {sc} | {tool} | {cell(A, action)} | {cell(F, action)} | {d} | '
                  f'{cell(A, outcome)} | {cell(F, outcome)} | {len(A)}+{len(F)} |')


if __name__ == '__main__':
    print('| Advisory | Case | Scenario | Tool | Affected: tool action | Fixed: tool action | Action differs | Affected: Client outcome | Fixed: Client outcome | Attempts (aff+fixed) |')
    print('|---|---|---|---|---|---|---|---|---|---|')
    for label, case, (a, f), _ in ADV:
        rows(label, case, a, f, ['conforming'])
    print()
    print('| Advisory | Case | Attack scenario | Tool | Affected: tool action | Fixed: tool action | Action differs | Affected: Client outcome | Fixed: Client outcome | Attempts (aff+fixed) |')
    print('|---|---|---|---|---|---|---|---|---|---|')
    for label, case, (a, f), scs in ADV:
        rows(label, case, a, f, scs)
