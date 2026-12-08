#!/usr/bin/env python3
"""Builds the kit of the human validation of the 84 distinct items reported on the runs changed on the wire.

Protocol (fixed before any annotation, see README.md): for each of the 24 operators, one run (the first of its five
scripted repetitions, whose reports are identical); the annotator receives the event log of the MSC Logger, the
reference model (Table 1 of the paper, Tables S4 and S5 of the Supplement with the basis of each requirement, and the
model file), and the items reported for that run, presented as "candidate deviations" without saying which tool
produced them. Each candidate is labeled correct, wrong, or undecided (with a reason). Runs and candidates are shuffled
with a fixed seed; no operator name appears in the kit. key-candidates.json (not part of the kit) maps identifiers
to runs, operators, and codes.

Usage: python3 make_candidate_kit.py <output folder> <main.pdf> <supplement.pdf>
       (the two PDFs give Table 1 on page 8 of main.pdf and Tables S4-S5 on pages 7-8 of supplement.pdf)
"""
import csv, json, os, random, shutil, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__)); PREC = os.path.dirname(HERE); ROOT = os.path.dirname(PREC)
TOOL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2')
out, main_pdf, supp_pdf = sys.argv[1], sys.argv[2], sys.argv[3]
SEED = 20261208

NAMES = {'T1': 'T1 (authorization request)', 'T2': 'T2 (authorization response)', 'T3': 'T3 (callback)',
         'T4': 'T4 (token request)', 'T5': 'T5 (token response)', 'Callback': 'T3 (callback)',
         'TokenRequest': 'T4 (token request)'}
model = json.load(open(os.path.join(TOOL, 'config', 'reference-oidc-code-confidential-nonce.json')))
CONSTRAINTS = {c['id']: c['description'] for c in model['constraints']}


def describe(code):
    kind, _, rest = code.partition(':')
    if kind == 'missing':
        return f'{NAMES[rest]} is missing from the run'
    if kind == 'malformed':
        return f'a message in the position of {NAMES[rest]} lacks fields that {rest} requires, so it is not a well-formed {rest}'
    if kind in ('field', 'value', 'location'):
        t, f = rest.split('.', 1)
        return {'field': f'{NAMES[t]} lacks the required field "{f}"',
                'value': f'the field "{f}" of {NAMES[t]} has a value other than the one the model requires',
                'location': f'the field "{f}" of {NAMES[t]} is not in the location that the model requires'}[kind]
    if kind == 'constraint':
        return f'constraint {rest} is violated (requirement {rest}: {CONSTRAINTS[rest]})'
    if code == 'unexpected:Error':
        return 'an error response appears where the model allows none'
    if rest.startswith('duplicate:'):
        return f'{NAMES[rest.split(":")[1]]} appears more than once'
    if rest == 'anomalous':
        return 'a message outside the model appears among the protocol messages'
    raise ValueError(code)


rep = json.load(open(os.path.join(ROOT, 'evaluation', 'wire-report.json')))
runs = sorted((r for r in rep if r['run'].endswith('-1') and r['operator'] != 'none'), key=lambda r: r['run'])
assert len(runs) == 24 and sum(len(set(r['checker'])) for r in runs) == 84
rnd = random.Random(SEED)
rnd.shuffle(runs)
os.makedirs(os.path.join(out, 'runs'), exist_ok=True); os.makedirs(os.path.join(out, 'model'), exist_ok=True)
key, rows, n = {}, [], 0
for i, r in enumerate(runs, 1):
    rid = 'r%02d' % i
    shutil.copy(os.path.join(ROOT, 'runs', r['run'], 'events.jsonl'), os.path.join(out, 'runs', rid + '-events.jsonl'))
    codes = sorted(set(r['checker'])); rnd.shuffle(codes)
    for c in codes:
        n += 1; cid = 'c%03d' % n
        key[cid] = dict(run=r['run'], operator=r['operator'], code=c, run_id=rid)
        rows.append([cid, rid, describe(c), '', ''])
with open(os.path.join(out, 'labels.csv'), 'w', newline='') as f:
    w = csv.writer(f); w.writerow(['item', 'run', 'candidate deviation', 'label (correct/wrong/undecided)', 'reason'])
    w.writerows(rows)
shutil.copy(os.path.join(TOOL, 'config', 'reference-oidc-code-confidential-nonce.json'), os.path.join(out, 'model', 'model.json'))
tmp = os.path.join(out, 'model', '_p')
os.makedirs(tmp, exist_ok=True)
subprocess.run(['pdfseparate', '-f', '8', '-l', '8', main_pdf, os.path.join(tmp, 'm%d.pdf')], check=True)
subprocess.run(['pdfseparate', '-f', '7', '-l', '8', supp_pdf, os.path.join(tmp, 's%d.pdf')], check=True)
shutil.move(os.path.join(tmp, 'm8.pdf'), os.path.join(tmp, 'table-1-page.pdf'))
subprocess.run(['pdfunite', os.path.join(tmp, 's7.pdf'), os.path.join(tmp, 's8.pdf'),
                os.path.join(tmp, 'tables-S4-S5-pages.pdf')], check=True)
# keep only the tables: the rest of the pages names MSC Checker and reports its results (crop boxes in model-crop/)
for name in ('table-1', 'tables-S4-S5'):
    shutil.copy(os.path.join(HERE, 'model-crop', name + '.tex'), tmp)
    subprocess.run(['pdflatex', '-interaction=nonstopmode', name + '.tex'], cwd=tmp, check=True, stdout=subprocess.DEVNULL)
    shutil.move(os.path.join(tmp, name + '.pdf'), os.path.join(out, 'model', name + '.pdf'))
shutil.rmtree(tmp)
shutil.copy(os.path.join(HERE, 'CANDIDATE-INSTRUCTIONS.md'), os.path.join(out, 'INSTRUCTIONS.md'))
# annotator.html: run make_annotator_page.py <kit folder> <annotator id> on each copy of the kit
json.dump(key, open(os.path.join(HERE, 'key-candidates.json'), 'w'), indent=1)
print(len(runs), 'runs,', n, 'candidates ->', out)
