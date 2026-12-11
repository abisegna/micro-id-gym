"""Differences between the affected and the fixed release, per tool. Usage: python compare.py oauch|oidf <dep> <aff> <fix>"""
import json, os, sys, glob
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'idp-results')


def oauch(dep, rel):
    return json.load(open(os.path.join(R, 'oauch', f'{dep}-{rel}', 'outcomes.json')))


def oidf(dep, rel):
    out = {}
    for f in glob.glob(os.path.join(R, 'oidf', f'{dep}-{rel}', '*', 'summary.json')):
        s = json.load(open(f))
        seen = {}
        for r in s['rows']:
            k = f"{s['plan'].replace('-certification-test-plan','').replace('-test-plan','')}/{r['module']}"
            seen[k] = seen.get(k, 0) + 1
            if seen[k] > 1: k += f'#{seen[k]}'      # a plan may list a module once per response_type
            out[k] = r['verdict']
    return out


if __name__ == '__main__':
    tool, dep, a, f = sys.argv[1:5]
    A, F = globals()[tool](dep, a), globals()[tool](dep, f)
    diff = {k: (A.get(k), F.get(k)) for k in sorted(set(A) | set(F)) if A.get(k) != F.get(k)}
    print(f'{tool} {dep} {a} vs {f}: {len(A)} / {len(F)} results, {len(diff)} differ')
    for k, (x, y) in diff.items(): print(f'  {k.split("Tests.")[-1]}: {x} -> {y}')
