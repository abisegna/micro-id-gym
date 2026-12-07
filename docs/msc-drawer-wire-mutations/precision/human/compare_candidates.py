#!/usr/bin/env python3
"""Scores the human validation of the 84 candidate deviations (protocol in README.md).

Usage: python3 compare_candidates.py labels-H1.csv labels-H2.csv [labels-final.csv]

- First pass: counts per label for each annotator, observed agreement and Cohen's kappa over the three labels
  (correct, wrong, undecided), computed on the two independent files before any discussion.
- Final labels (optional, after the two annotators discussed their disagreements): counts per label, and the
  comparison with the language-model annotators of ../precision-results.json, whose classification of an item is
  "undecided" if its (operator, code) is among the items on which they did not agree, "wrong" if judged wrong by
  both (none), and "correct" otherwise.
Writes candidates-results.md and candidates-results.json next to this script.
"""
import collections, csv, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__)); PREC = os.path.dirname(HERE)
LABELS = ('correct', 'wrong', 'undecided')
key = json.load(open(os.path.join(HERE, 'key-candidates.json')))


def read(p):
    out = {}
    for row in csv.reader(open(p, newline='')):
        if not row or row[0] == 'item':
            continue
        lab = row[3].strip().lower()
        if lab not in LABELS:
            sys.exit(f'{p}: item {row[0]} has label "{row[3]}"')
        out[row[0]] = (lab, row[4].strip() if len(row) > 4 else '')
    if set(out) != set(key):
        sys.exit(f'{p}: items differ from the key ({len(out)} vs {len(key)})')
    return out


def kappa(a, b):
    n = len(a); po = sum(a[i] == b[i] for i in a) / n
    ca, cb = collections.Counter(a.values()), collections.Counter(b.values())
    pe = sum(ca[l] * cb[l] for l in LABELS) / n / n
    return po, (po - pe) / (1 - pe) if pe < 1 else float('nan')


h1, h2 = read(sys.argv[1]), read(sys.argv[2])
l1, l2 = {i: v[0] for i, v in h1.items()}, {i: v[0] for i, v in h2.items()}
po, k = kappa(l1, l2)
res = dict(items=len(key), H1=dict(collections.Counter(l1.values())), H2=dict(collections.Counter(l2.values())),
           observed_agreement=po, cohen_kappa=k,
           disagreements=[dict(item=i, **key[i], H1=h1[i], H2=h2[i]) for i in sorted(key) if l1[i] != l2[i]])
L = ['# Human validation of the 84 candidate deviations', '',
     '| | correct | wrong | undecided |', '|---|---|---|---|']
for who, lab in (('H1', l1), ('H2', l2)):
    c = collections.Counter(lab.values()); L.append(f"| {who} (first pass) | {c['correct']} | {c['wrong']} | {c['undecided']} |")
L += ['', f'Observed agreement {po:.3f}; Cohen\'s kappa {k:.3f} ({len(res["disagreements"])} disagreements).']
if len(sys.argv) > 3:
    fin = {i: v[0] for i, v in read(sys.argv[3]).items()}
    pr = json.load(open(os.path.join(PREC, 'precision-results.json')))
    und = {(x['operator'], x['code']) for x in pr['non_agreed']}
    llm = {i: ('undecided' if (key[i]['operator'], key[i]['code']) in und else 'correct') for i in key}
    c = collections.Counter(fin.values())
    same = sum(fin[i] == llm[i] for i in key)
    res.update(final=dict(c), agreement_with_llm=same,
               differences_with_llm=[dict(item=i, **key[i], human=fin[i], llm=llm[i]) for i in sorted(key) if fin[i] != llm[i]])
    L += [f"| final (after discussion) | {c['correct']} | {c['wrong']} | {c['undecided']} |", '',
          f'Final labels equal to the classification of the language-model annotators: {same} of {len(key)}.']
    for d in res['differences_with_llm']:
        L.append(f"- {d['operator']} {d['code']}: human {d['human']}, language models {d['llm']}")
json.dump(res, open(os.path.join(HERE, 'candidates-results.json'), 'w'), indent=1)
open(os.path.join(HERE, 'candidates-results.md'), 'w').write('\n'.join(L) + '\n')
print('\n'.join(L))
