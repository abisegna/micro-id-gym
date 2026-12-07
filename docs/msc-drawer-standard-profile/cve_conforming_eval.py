#!/usr/bin/env python3
"""Conforming logins of the software with known vulnerabilities, with the strict and with the relaxed profile.

The count of conforming logins in standard_profile_eval.py (55 logins of the eleven unmodified Clients) left out the
conforming logins recorded in ../msc-drawer-known-cves and ../msc-drawer-conformance-authentik-saml. This script adds
them: five pairs of releases, two releases each, five conforming logins per release (50 logins). Nothing is run again;
the same MSC Checker (frozen at fcaa97d, via MSC_JAR) is applied to the recorded logs with the model each experiment
used (strict profile) and with the relaxed profile derived from it as in standard_profile_eval.py. For better-auth
the logins of the third configuration are used, the first in which a login can complete. authentik is checked with
the SAML model of its experiment; the relaxed profile drops only OIDC requirements, so it equals the strict one there.

Predictions, fixed before this script was first run:
  R1  With the strict profile, exactly the 20 conforming logins of fastapi-sso and better-auth are reported, only with
      codes among field:T1.nonce, field:T4.Authorization, and malformed:T4; the 30 of Authlib, python-social-auth, and
      authentik are not reported.
  R2  With the relaxed profile, none of the 50 is reported.
  R3  Pooled with the 55 earlier logins: 65 of 105 reported with the strict profile, 10 of 105 with the relaxed one.

Usage: MSC_JAR=<jar of fcaa97d> python3 -I cve_conforming_eval.py
Writes cve-conforming-results.md and cve-conforming-report.json.
"""
import json, os, subprocess
HERE = os.path.dirname(os.path.abspath(__file__))
DOCS = os.path.dirname(HERE)
TOOL = os.path.join(os.path.dirname(DOCS), 'frontend', 'msc-logger-2')
JAR = os.environ.get('MSC_JAR') or os.path.join(TOOL, 'msc-logger-2.jar')
JAVA = os.path.join(os.environ.get('JAVA_HOME') or subprocess.run(['/usr/libexec/java_home'], capture_output=True, text=True).stdout.strip(), 'bin', 'java')
src = open(os.path.join(HERE, 'standard_profile_eval.py')).read()
g = {'__file__': os.path.join(HERE, 'standard_profile_eval.py'), 'json': json}
exec(compile(src[src.index('DROP ='):src.index('def check(')], 'standard_profile_eval.py', 'exec'), g)
standard_model, standard_events = g['standard_model'], g['standard_events']
CFG = os.path.join(TOOL, 'config')
KC, SAML = os.path.join(DOCS, 'msc-drawer-known-cves'), os.path.join(DOCS, 'msc-drawer-conformance-authentik-saml')
# software: (directory of the runs, model, redirection URI replacing http://localhost:5050/cb, run prefixes, OIDC?)
SOFTWARE = {
    'fastapi-sso': (KC, os.path.join(CFG, 'reference-oidc-code-confidential.json'), None,
                    ['fastapi-sso-0.18.0-conforming-', 'fastapi-sso-0.19.0-conforming-'], True),
    'Authlib': (KC, os.path.join(CFG, 'reference-oidc-code-confidential.json'), None,
                ['authlib-1.6.5-conforming-', 'authlib-1.6.6-conforming-'], True),
    'python-social-auth': (KC, os.path.join(CFG, 'reference-oidc-code-confidential-nonce-appaccess.json'), None,
                           ['socialauth-6.1.1-conforming-', 'socialauth-6.2.0-conforming-'], True),
    'better-auth': (KC, os.path.join(CFG, 'reference-oidc-code-confidential.json'), 'http://localhost:5050/api/auth/oauth2/callback/kc',
                    ['fixed-better-auth-1.6.1-conforming-', 'fixed-better-auth-1.6.2-conforming-'], True),
    'authentik': (SAML, os.path.join(SAML, 'reference-saml-authentik.json'), None, ['conforming-9100-', 'conforming-9101-'], False),
}
WORK = os.path.join(HERE, 'work', 'cve-conforming')
os.makedirs(WORK, exist_ok=True)


def check(model, logs):
    out = os.path.join(WORK, '_report.json')
    subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', model] + logs + ['--json', out], check=True, stdout=subprocess.DEVNULL)
    return {os.path.basename(os.path.dirname(x['run'])): sorted({v['code'] for v in x['violations']}) for x in json.load(open(out))}


rows = []
for sw, (base, model, cb, prefixes, oidc) in SOFTWARE.items():
    runs = sorted(r for r in os.listdir(os.path.join(base, 'runs')) if any(r.startswith(p) and r[len(p):].isdigit() for p in prefixes))
    m = json.load(open(model))
    if cb:
        m = json.loads(json.dumps(m).replace('http://localhost:5050/cb', cb))
    strict_model, relaxed_model = os.path.join(WORK, sw + '-strict.json'), os.path.join(WORK, sw + '-relaxed.json')
    json.dump(m, open(strict_model, 'w'), indent=1)
    json.dump(standard_model(m) if oidc else m, open(relaxed_model, 'w'), indent=1)
    logs, rlogs = [], []
    for r in runs:
        d = os.path.join(WORK, r); os.makedirs(d, exist_ok=True)
        logs.append(os.path.join(base, 'runs', r, 'events.jsonl'))
        if oidc:
            standard_events(logs[-1], os.path.join(d, 'events.jsonl'))
        else:
            open(os.path.join(d, 'events.jsonl'), 'w').write(open(logs[-1]).read())
        rlogs.append(os.path.join(d, 'events.jsonl'))
    strict, relaxed = check(strict_model, logs), check(relaxed_model, rlogs)
    for r in runs:
        rows.append(dict(software=sw, run=r, strict=strict[r], relaxed=relaxed[r]))

ALLOWED = {'field:T1.nonce', 'field:T4.Authorization', 'malformed:T4'}
r1 = all((bool(r['strict']) == (r['software'] in ('fastapi-sso', 'better-auth'))) and set(r['strict']) <= ALLOWED for r in rows)
r2 = not any(r['relaxed'] for r in rows)
ns, nr = sum(bool(r['strict']) for r in rows), sum(bool(r['relaxed']) for r in rows)
json.dump(rows, open(os.path.join(HERE, 'cve-conforming-report.json'), 'w'), indent=1)
L = ['# Conforming logins of the software with known vulnerabilities, strict and relaxed profile', '',
     f'{len(rows)} recorded conforming logins; MSC Checker frozen at fcaa97d.', '',
     '| Software | Logins | Strict profile | Relaxed profile |', '|---|---|---|---|']
for sw in SOFTWARE:
    rs = [r for r in rows if r['software'] == sw]
    L.append(f"| {sw} | {len(rs)} | {' / '.join(sorted({', '.join(r['strict']) or 'none' for r in rs}))} | "
             f"{' / '.join(sorted({', '.join(r['relaxed']) or 'none' for r in rs}))} |")
L += ['', '| Check | Result |', '|---|---|',
      f'| Reported, strict profile | {ns}/{len(rows)} |', f'| Reported, relaxed profile | {nr}/{len(rows)} |',
      f"| R1 | {'holds' if r1 else 'FAILS'} |", f"| R2 | {'holds' if r2 else 'FAILS'} |",
      f'| R3 (pooled with the 55 earlier logins: 45 strict, 10 relaxed) | strict {45 + ns}/{55 + len(rows)}, relaxed {10 + nr}/{55 + len(rows)} |']
open(os.path.join(HERE, 'cve-conforming-results.md'), 'w').write('\n'.join(L) + '\n')
print('\n'.join(L))
