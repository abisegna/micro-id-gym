#!/usr/bin/env python3
"""Compares the two human annotators with each other and with the language-model annotators on the 84 distinct
reported items (operator, code). Classification of an item, as in ../compare.py: correct if primary or judged
present by both annotators (listed in pass 1 or 'real' in pass 2); wrong if judged 'wrong' by both; indeterminate
otherwise. Agreement: Cohen's kappa of the two humans on the per-item verdict present / wrong / indeterminate, where
an annotator's verdict is 'present' if listed in pass 1 or 'real' in pass 2.

Usage: python3 compare_human.py   (reads annotations-H1.csv, annotations-H2.csv, pass2-H1.csv, pass2-H2.csv)
Writes human-results.md and human-results.json."""
import collections, csv, json, os
HERE = os.path.dirname(os.path.abspath(__file__)); PREC = os.path.dirname(HERE); ROOT = os.path.dirname(PREC)
key = json.load(open(os.path.join(HERE, 'key-human.json')))
rep = {r['run']: r for r in json.load(open(os.path.join(ROOT, 'evaluation', 'wire-report.json')))}
items = [(rid, c) for rid in sorted(key) for c in rep[key[rid]]['checker']]


def verdicts(a):
    p1 = {(r['run'], r['code'].strip()) for r in csv.DictReader(open(os.path.join(HERE, f'annotations-{a}.csv')))}
    p2 = {(r['run'], r['code'].strip()): r['verdict'].strip() for r in csv.DictReader(open(os.path.join(HERE, f'pass2-{a}.csv')))}
    return {i: 'present' if i in p1 or p2.get(i) == 'real' else ('wrong' if p2.get(i) == 'wrong' else 'indeterminate') for i in items}


h1, h2 = verdicts('H1'), verdicts('H2')
cats = ['present', 'wrong', 'indeterminate']
n = len(items); po = sum(h1[i] == h2[i] for i in items) / n
pe = sum((sum(h1[i] == c for i in items) / n) * (sum(h2[i] == c for i in items) / n) for c in cats)
kappa = (po - pe) / (1 - pe) if pe < 1 else 1.0


def cls(i):
    primary = i[1] in rep[key[i[0]]]['primary']
    if primary or (h1[i] == 'present' and h2[i] == 'present'):
        return 'correct'
    return 'wrong' if h1[i] == 'wrong' and h2[i] == 'wrong' else 'indeterminate'


llm = json.load(open(os.path.join(PREC, 'precision-results.json')))
llm_indet = {(x['operator'], x['code']) for x in llm['non_agreed']}   # the language-model annotators judged no item wrong


def llm_cls(i):
    return 'indeterminate' if (rep[key[i[0]]]['operator'], i[1]) in llm_indet else 'correct'


res = {'items': n, 'classification': collections.Counter(cls(i) for i in items), 'observed_agreement': po, 'kappa': kappa,
       'disagreements': [(key[i[0]], i[1], h1[i], h2[i]) for i in items if h1[i] != h2[i]],
       'same_class_as_llm': sum(cls(i) == llm_cls(i) for i in items),
       'differs_from_llm': [(key[i[0]], i[1], cls(i), llm_cls(i)) for i in items if cls(i) != llm_cls(i)]}
json.dump(res, open(os.path.join(HERE, 'human-results.json'), 'w'), indent=1, default=list)
L = ['# Human annotation of the 84 distinct reported items', '',
     f"Items: {n}; correct {res['classification']['correct']}, wrong {res['classification']['wrong']}, indeterminate {res['classification']['indeterminate']}.",
     f"Agreement of the two annotators: {po:.3f} observed, Cohen's kappa {kappa:.3f}.", '',
     'Disagreements (run, code, H1, H2):'] + [f'- {d}' for d in res['disagreements']] + ['',
     f"Same classification as the language-model annotators: {res['same_class_as_llm']}/{n}.",
     'Items classified differently (run, code, humans, language models):'] + [f'- {d}' for d in res['differs_from_llm']]
open(os.path.join(HERE, 'human-results.md'), 'w').write('\n'.join(L) + '\n')
print('\n'.join(L))
