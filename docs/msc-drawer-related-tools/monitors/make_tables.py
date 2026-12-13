"""Tables of RESULTS.md, counted from runs/*/*/run.json (every attempt). Usage: python3 make_tables.py > tables.md"""
import glob, json, os, re
HERE = os.path.dirname(os.path.abspath(__file__))
runs = [json.load(open(f)) for f in sorted(glob.glob(os.path.join(HERE, 'runs', '*', '*', 'run.json')))]
REL = {'fastapi-sso': ['0.18.0', '0.19.0'], 'authlib-csrf': ['1.6.5', '1.6.6'], 'better-auth': ['1.6.1', '1.6.2'], 'fastapi-users': ['15.0.1', '15.0.2'],
       'social-auth': ['6.1.1', '6.2.0'], 'authlib-as-44681': ['1.6.11', '1.6.12'], 'authlib-as-41479': ['1.6.9', '1.6.10'], 'authlib-as-114619': ['1.8.0', '1.9.0']}
SC = ['conforming', 'state-forged', 'state-removed', 'login-csrf', 'login-csrf-cold', 'code-injected', 'attack', 'unissued']
# attempts that are not measurements of the tool (RESULTS.md, "Attempts not counted")
def excluded(r):
    t, n = r['run'].split('/'); k = int(n.rsplit('-', 1)[1])
    if t == 'none' and n == 'fastapi-sso-0.18.0-conforming-1': return True                       # Chromium 120 did not start
    if t == 'bulwark-idp' and r['case'] == 'authlib-as-44681' and (('1.6.11' in n and ((r['scenario'] == 'conforming' and k <= 7) or (r['scenario'] != 'conforming' and k <= 5))) or ('1.6.12' in n and k <= 4)): return True
    if t == 'none-idp' and r['case'] == 'authlib-as-44681' and k == 1: return True               # before AUTHLIB_INSECURE_TRANSPORT was set
    return False

def action(r):
    t = r['run'].split('/')[0]
    if t == 'wpse':
        b = r['tool_blocking_lines']
        if not b: return 'allowed'
        return 'BLOCKED request to the callback' + (' (integrity check on state failed)' if any('Integrity check failed' in l for l in b) else ' (no transition for this message)')
    if t == 'bulwark-sw':
        if not r['tool_blocking_lines']: return 'allowed' if r['scenario'] != 'login-csrf-cold' else 'not active (service worker not installed)'
        return 'answered 418 "match error!" ' + ('after the Client\'s answer (Client did not answer 200)' if r['callback_reached_client'] else 'without forwarding the callback')
    if t == 'bulwark-idp':
        if r['monitor_blocked']: return 'BLOCKED token request (500)' if r.get('token') == 500 else 'BLOCKED (500)'
        return 'allowed'
    return '-'

def outcome(r):
    if 'final_page' in r:
        p = (r.get('final_page') or 'no page')
        p = re.sub(r'<jwt:\w+>', '<jwt>', p)
        for a, b in (('localhost is blocked', 'page blocked by the extension'), ('Error match error!', 'monitor error page'), ('This page isn', 'no response (HTTP 500)')):
            if p.startswith(a): p = b
        p = p[:46]
        return p + f"; token requests at IdP: {len(r['idp_code_to_token']) if isinstance(r['idp_code_to_token'], list) else '?'}"
    if r['scenario'] == 'conforming': return f"authorization {r.get('authorization')}, token {r.get('token')}"
    if r['scenario'] == 'attack': return r.get('outcome', '')
    return f"token {r.get('token')}"

def table(tool, cases, base):
    print(f'| Case | Scenario | Affected: {tool} action | Affected: outcome | Fixed: {tool} action | Fixed: outcome | Action differs | Without monitor (affected / fixed) | Runs |\n|---|---|---|---|---|---|---|---|---|')
    for c in cases:
        for sc in SC:
            cell = {}
            for i, rel in enumerate(REL[c]):
                rs = [r for r in runs if r['run'].startswith(tool + '/') and r['case'] == c and r['release'] == rel and r['scenario'] == sc and not excluded(r)]
                bs = [r for r in runs if r['run'].startswith(base + '/') and r['case'] == c and r['release'] == rel and r['scenario'] == sc.replace('-cold', '') and not excluded(r)]
                cell[i] = (rs, bs)
            if not cell[0][0] and not cell[1][0]: continue
            col = lambda rs, f: ' / '.join(sorted({f(r) for r in rs}, key=str)) or 'not run'
            cnt = lambda rs, f: ' / '.join(f'{v} ({sum(1 for r in rs if f(r) == v)}/{len(rs)})' for v in sorted({f(r) for r in rs})) or 'not run'
            a0, a1 = {action(r) for r in cell[0][0]}, {action(r) for r in cell[1][0]}
            d = 'no' if a0 == a1 else 'yes' if not (a0 & a1) else 'not consistently (see runs)'
            print(f"| {c} | {sc} | {cnt(cell[0][0], action)} | {col(cell[0][0], outcome)} | {cnt(cell[1][0], action)} | {col(cell[1][0], outcome)} | {d} | "
                  f"{col(cell[0][1], outcome)} / {col(cell[1][1], outcome)} | {len(cell[0][0])}+{len(cell[1][0])} |")
    print()

CL = ['fastapi-sso', 'authlib-csrf', 'better-auth', 'fastapi-users', 'social-auth']; AS = ['authlib-as-44681', 'authlib-as-41479', 'authlib-as-114619']
print('### WPSE\n'); table('wpse', CL, 'none')
print('### Bulwark, service-worker monitor of the RP\n'); table('bulwark-sw', CL, 'none')
print('### Bulwark, proxy monitor of the IdP\n'); table('bulwark-idp', AS, 'none-idp')
print('### Counts\n')
for t in ('wpse', 'bulwark-sw', 'bulwark-idp', 'none', 'none-idp'):
    rs = [r for r in runs if r['run'].startswith(t + '/')]
    print(f"- `runs/{t}/`: {len(rs)} run directories, {sum(excluded(r) for r in rs)} not counted (set-up failures, listed below), {len(rs) - sum(excluded(r) for r in rs)} counted.")
