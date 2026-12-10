"""Profile v2 on the captures of the unseen-CVE runs: the v2 model of each deployment (the v1 deployment model with the
v2 changes of the reference model: C22 'via', C26, C27) is written to models-v2/, and the v2 Checker is run on the
existing captures (development check, written to runs-v2/_recheck/). Usage: MSC_PROFILE=v2 MSC_DEV=1 python3 evaluation/recheck_v2.py slug [slug ...]"""
import glob, json, os, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import runner as R
os.makedirs(os.path.join(R.ROOT, 'models-v2'), exist_ok=True)

def v2_model(v1_path):
    m = json.load(open(v1_path))
    base = 'reference-oidc-code-confidential-nonce-appaccess.json' if any(t['id'] == 'T6' for t in m['transitions']) else 'reference-oidc-code-confidential.json'
    ref = {c['id']: c for c in json.load(open(os.path.join(R.TOOL, 'config', base)))['constraints']}
    relaxed = v1_path.endswith('.relaxed.json')
    for c in m['constraints']:
        if c['id'] == 'C22': c['via'] = ref['C22']['via']
    have = {c['id'] for c in m['constraints']}
    m['constraints'] += [ref[k] for k in ('C26', 'C27') if k in ref and k not in have and not (relaxed and ref[k].get('profile') == 'strict')]
    out = os.path.join(R.ROOT, 'models-v2', os.path.basename(v1_path)); json.dump(m, open(out, 'w'), indent=1); return out

for slug in sys.argv[1:]:
    runs = sorted(d for d in glob.glob(os.path.join(R.ROOT, 'runs', slug + '-*')) if os.path.exists(os.path.join(d, 'events.jsonl')))
    for prof in ('', '.relaxed'):
        model = v2_model(os.path.join(R.ROOT, 'models', slug + prof + '.json'))
        res = R.checker(model, [os.path.relpath(os.path.join(d, 'events.jsonl'), R.ROOT) for d in runs])
        json.dump(res, open(os.path.join(R.ROOT, 'runs-v2', '_recheck', f'_v2-{slug}{prof}.json'), 'w'), indent=1)
        print(f'== {slug} {"relaxed" if prof else "strict"}')
        for k, v in sorted(res.items()): print(f'  {k:45s} {[x for x in v if x.startswith("constraint:")]}')
