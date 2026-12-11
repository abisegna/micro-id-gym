"""Summary numbers of the profile-v2 runs (evaluation/<case>-report-v2.json): for each case, the attack runs whose
deviations include the requirement, on the affected and on the fixed release, and the conforming runs with any
deviation, in the strict and the relaxed profile. "Detected" as in RESULTS.md: the requirement is violated in the
attack runs of the affected release and in none of those of the fixed release. Usage: python3 evaluation/compose_results_v2.py"""
import json, os
HERE = os.path.dirname(os.path.abspath(__file__))
CASES = [  # (#, slug, affected, fixed, requirement)
    (1, 'fastapi-users', '15.0.1', '15.0.2', 'C26'), (2, 'authlib-cache', '1.6.10', '1.6.11', 'C7'), (3, 'roadiz', '2.7.17', '2.7.18', 'C9'),
    (4, 'airflow-keycloak', '0.6.0', '0.7.0', 'C23'), (6, 'feathers', '5.0.41', '5.0.42', 'C23'), (7, 'nextauth', '4.24.14', '4.24.15', 'C21'),
    (8, 'authlib-nonce', '1.8.0', '1.9.0', 'C9'), (9, 'vikunja', '2.3.0', '2.4.0', 'C27'), (10, 'gpustack', '2.2.1', '2.2.2', 'C23'),
    (11, 'lightsaml', '4.7.0', '4.7.1', 'C23'), (12, 'simplesamlphp', '2.5.0', '2.5.2', 'C21'), (13, 'simplesamlphp-artifact', '2.5.0', '2.5.2', 'C23'),
    (14, 'saml2-artifact', '6.2.3', '6.2.4', 'C23')]
out = []
for n, slug, aff, fix, req in CASES:
    p = os.path.join(HERE, f'{slug}-report-v2.json')
    if not os.path.exists(p): out.append(dict(n=n, slug=slug, missing=True)); continue
    rows = json.load(open(p)); c = 'constraint:' + req
    att = lambda rel, prof: sum(1 for r in rows if r['release'] == rel and r['scenario'] != 'conforming' and c in r[prof])
    tot = lambda rel: sum(1 for r in rows if r['release'] == rel and r['scenario'] != 'conforming')
    conf = lambda prof: sum(1 for r in rows if r['scenario'] == 'conforming' and r[prof])
    confc = lambda prof: sum(1 for r in rows if r['scenario'] == 'conforming' and any(v.startswith('constraint:') for v in r[prof]))
    e = dict(n=n, slug=slug, releases=f'{aff} / {fix}', requirement=req)
    for prof in ('strict', 'relaxed'):
        e[prof] = dict(affected=f'{att(aff, prof)}/{tot(aff)}', fixed=f'{att(fix, prof)}/{tot(fix)}', conforming_flagged=conf(prof),
                       conforming_constraint=confc(prof), detected=att(aff, prof) == tot(aff) > 0 and att(fix, prof) == 0)
    out.append(e)
json.dump(out, open(os.path.join(HERE, 'results-v2-summary.json'), 'w'), indent=1)
for e in out:
    if e.get('missing'): print(e['n'], e['slug'], 'no v2 report'); continue
    s, r = e['strict'], e['relaxed']
    print(f"{e['n']:>2} {e['slug']:<24} {e['requirement']:<4} strict {s['affected']} {s['fixed']} conf {s['conforming_flagged']} (constraints {s['conforming_constraint']}) det {s['detected']} | "
          f"relaxed {r['affected']} {r['fixed']} conf {r['conforming_flagged']} (constraints {r['conforming_constraint']}) det {r['detected']}")
