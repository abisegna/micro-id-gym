"""Browser-visible part of the runs of the known vulnerabilities: do the messages that the browser sees tell the
affected release from its fix, without the messages between Client and IdP?

The runs are used unchanged. For every run, MSC Checker (frozen at fcaa97d, passed via MSC_JAR) is applied to the
events of the run without those between Client and IdP, with the browser-visible part of the model
(../msc-drawer-conformance-keycloak/evaluation/reference-browser-only.json, only the redirection URI of the Client
replaced). The full report is the one already recorded by each experiment. authentik (SAML) is left out: in the
POST binding every message passes through the browser, so its browser-visible part is the whole capture.

For each software and scenario, the two releases are "separated" by a report if no report of a run of the affected
release equals a report of a run of the fixed release. A login "completes" if the browser ends on the page that the
Client shows after a login (Login completed, or the application page for python-social-auth).

Predictions, fixed before this script was first run (the runs themselves are those already reported, except the
Authlib login CSRF and the third better-auth configuration, pre-registered in the same commit):
  B1  In every software and scenario, the browser-only report separates the two releases exactly when the login
      completes in the runs of one release and in none of the other.
  B2  Where the affected release redeemed the code but no login completed with either release (Authlib with a
      foreign valid state; better-auth with the state in a cookie and a forged state), the browser-only reports of
      the two releases are equal, and the full report separates them with C7.

Usage: MSC_JAR=<jar of fcaa97d> python3 evaluation/browser_view_cves.py
Writes evaluation/browser-view-cves.json and evaluation/browser-view-cves.md.
"""
import json, os, subprocess, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2')
JAR = os.environ.get('MSC_JAR') or os.path.join(TOOL, 'msc-logger-2.jar')
JH = os.environ.get('JAVA_HOME') or subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip()
JAVA = os.path.join(JH, 'bin', 'java')
BROWSER_MODEL = os.path.join(ROOT, '..', 'msc-drawer-conformance-keycloak', 'evaluation', 'reference-browser-only.json')
BACK = {('Client', 'AS'), ('AS', 'Client')}
# software: report file, affected release, fixed release, redirection URI of the Client
SOFTWARE = {
    'fastapi-sso': ('cve-report.json', 'fastapi-sso-0.18.0', 'fastapi-sso-0.19.0', 'http://localhost:5050/cb'),
    'Authlib': ('authlib-report.json', 'authlib-1.6.5', 'authlib-1.6.6', 'http://localhost:5050/cb'),
    'Authlib (login CSRF)': ('authlib-csrf-report.json', 'authlib-1.6.5', 'authlib-1.6.6', 'http://localhost:5050/cb'),
    'python-social-auth': ('social-auth-report.json', 'socialauth-6.1.1', 'socialauth-6.2.0', 'http://localhost:5050/complete/oidc-kc/'),
    'better-auth (state in a cookie)': ('ba-cookie-report.json', 'cookie-better-auth-1.6.1', 'cookie-better-auth-1.6.2',
                                        'http://localhost:5050/api/auth/oauth2/callback/kc'),
    'better-auth (login can complete)': ('ba-fixed-report.json', 'fixed-better-auth-1.6.1', 'fixed-better-auth-1.6.2',
                                         'http://localhost:5050/api/auth/oauth2/callback/kc'),
}


def completes(r):
    if 'app_access' in r:
        return r['app_access']
    return 'Login completed' in r.get('outcome', '')


tmp = tempfile.mkdtemp()
rows = []
for sw, (rep, aff, fix, cb) in SOFTWARE.items():
    runs = [r for r in json.load(open(os.path.join(HERE, rep))) if r['version'] in (aff, fix)]
    for r in runs:
        r.setdefault('scenario', 'login-csrf')
    model = os.path.join(tmp, 'model.json')
    open(model, 'w').write(open(BROWSER_MODEL).read().replace('http://localhost:5050/cb', cb))
    paths = []
    for r in runs:
        d = os.path.join(tmp, r['run']); os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, 'events.jsonl'), 'w') as out:
            for line in open(os.path.join(ROOT, 'runs', r['run'], 'events.jsonl')):
                e = json.loads(line)
                if (e['src'], e['dst']) not in BACK:
                    out.write(line)
        paths.append(os.path.join(d, 'events.jsonl'))
    out = os.path.join(tmp, 'report.json')
    subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', model] + paths + ['--json', out],
                   check=True, stdout=subprocess.DEVNULL)
    browser = {os.path.basename(os.path.dirname(x['run'])): sorted({v['code'] for v in x['violations']}) for x in json.load(open(out))}
    for scen in sorted({r['scenario'] for r in runs}, key=lambda s: (s != 'conforming', s)):
        a = [r for r in runs if r['version'] == aff and r['scenario'] == scen]
        f = [r for r in runs if r['version'] == fix and r['scenario'] == scen]
        if not a or not f:
            continue
        ba, bf = {tuple(browser[r['run']]) for r in a}, {tuple(browser[r['run']]) for r in f}
        fa, ff = {tuple(r['checker']) for r in a}, {tuple(r['checker']) for r in f}
        ca, cf = [completes(r) for r in a], [completes(r) for r in f]
        redeemed = all('CODE_TO_TOKEN' in r['idp_events'] for r in a)
        row = dict(software=sw, scenario=scen, runs=len(a) + len(f),
                   browser_affected=sorted(map(list, ba)), browser_fixed=sorted(map(list, bf)),
                   full_affected=sorted(map(list, fa)), full_fixed=sorted(map(list, ff)),
                   completes_affected=sum(ca), completes_fixed=sum(cf), affected_redeemed=redeemed,
                   browser_separates=not (ba & bf), full_separates=not (fa & ff))
        one_sided = (all(ca) and not any(cf)) or (all(cf) and not any(ca))
        row['B1'] = row['browser_separates'] == one_sided
        if redeemed and not any(ca) and not any(cf) and scen != 'conforming':
            row['B2'] = ba == bf and len(ba) == 1 and row['full_separates'] and all('constraint:C7' in r['checker'] for r in a)
        rows.append(row)

json.dump(rows, open(os.path.join(HERE, 'browser-view-cves.json'), 'w'), indent=1)


def show(s):
    return ' / '.join(', '.join(x) or 'none' for x in s)


L = ['# Known vulnerabilities: report on the browser-visible part', '',
     'Report of MSC Checker on the events without those between Client and IdP, compared with the full report.', '',
     '| Software | Scenario | Logins completed (affected / fixed) | Browser-only report, affected | Browser-only report, fixed | '
     'Separated by browser-only report | Separated by full report |', '|---|---|---|---|---|---|---|']
for r in rows:
    L.append(f"| {r['software']} | {r['scenario']} | {r['completes_affected']}/{r['completes_fixed']} | {show(r['browser_affected'])} | "
             f"{show(r['browser_fixed'])} | {'yes' if r['browser_separates'] else 'no'} | {'yes' if r['full_separates'] else 'no'} |")
b2 = [r for r in rows if 'B2' in r]
L += ['', '| Prediction fixed before the analysis | Cases in agreement / cases |', '|---|---|',
      f"| B1: the browser-only report separates the releases exactly when the login completes with one release only | {sum(r['B1'] for r in rows)}/{len(rows)} |",
      f"| B2: code redeemed by the affected release, no login completed: equal browser-only reports, C7 in the full report | {sum(r['B2'] for r in b2)}/{len(b2)} ({', '.join(r['software'] + ' ' + r['scenario'] for r in b2)}) |"]
open(os.path.join(HERE, 'browser-view-cves.md'), 'w').write('\n'.join(L) + '\n')
print('\n'.join(L))
