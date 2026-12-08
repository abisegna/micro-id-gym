#!/usr/bin/env python3
"""Scores the human annotation of the 125 wire runs (Python 3 standard library only).

Usage:
  python3 score.py sheet-A.csv pass2-A.csv sheet-B.csv pass2-B.csv [--out PREFIX] [--banner TEXT]
Writes PREFIX.md and PREFIX.json (default PREFIX: results) and prints the Markdown.
Reads KEY-DO-NOT-OPEN/key.json and pass2/reported-items.csv: run it only after both annotators closed pass 2.

Verdict of an annotator on a reported item (run, code): 'listed' if the code is in the annotator's pass-1 sheet for
that run (a trailing '?' counts as not listed), otherwise the pass-2 verdict (real / wrong / indeterminate), or
'unanswered' if missing. The annotator considers the item present if 'listed' or 'real'.
Classification (rule of ../precision/compare.py):
  primary       one of the deviations fixed for the operator before the runs (key.json);
  consequence   not primary, and present for both annotators;
  wrong         judged 'wrong' by both;
  indeterminate any other outcome. correct = primary + consequence.
A distinct item (operator, code) has the category shared by its occurrences; if they differ it is 'indeterminate'
(mixed) and is listed, unless all are correct (then correct)."""
import argparse, collections, csv, hashlib, json, os, re, sys

KIT = os.path.dirname(os.path.abspath(__file__))
VOCAB = re.compile(r'^(none|missing:t[1-5]|(field|value|location):t[1-5]\.[a-z0-9_.-]+|malformed:t[1-5]|constraint:c[1-8]'
                   r'|order:t[1-5]<t[1-5]|unexpected:duplicate:[a-z]+|unexpected:error|unexpected:anomalous)$')
warnings = []


def norm(c):
    return (c or '').strip().lower()


def rows(path):
    with open(path, encoding='utf-8-sig', newline='') as f:
        return list(csv.DictReader(l for l in f if not l.startswith('#')))


def kappa(pairs, cats=None):
    """Cohen's kappa over a list of (label_A, label_B). Returns (n, observed, kappa or None if undefined)."""
    n = len(pairs)
    if not n:
        return 0, None, None
    cats = cats or sorted({x for p in pairs for x in p})
    po = sum(a == b for a, b in pairs) / n
    pe = sum((sum(a == c for a, _ in pairs) / n) * (sum(b == c for _, b in pairs) / n) for c in cats)
    return n, po, (None if pe >= 1 else (po - pe) / (1 - pe))


def fmt(n, po, k):
    if not n:
        return 'no items'
    return 'n = %d, observed agreement %.3f, Cohen\'s kappa %s' % (n, po, 'undefined (one category only)' if k is None else '%.3f' % k)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('sheetA'); ap.add_argument('pass2A'); ap.add_argument('sheetB'); ap.add_argument('pass2B')
    ap.add_argument('--out', default=os.path.join(KIT, 'results')); ap.add_argument('--banner', default='')
    o = ap.parse_args()
    key = json.load(open(os.path.join(KIT, 'KEY-DO-NOT-OPEN', 'key.json')))['runs']
    op = {r: v['operator'] for r, v in key.items()}
    primary = {r: {norm(c) for c in v['primary']} for r, v in key.items()}
    reported = [(r['run_id'], r['deviation_code']) for r in rows(os.path.join(KIT, 'pass2', 'reported-items.csv'))]
    rep_set = {(r, norm(c)) for r, c in reported}
    disp = {(r, norm(c)): c for r, c in reported}

    listed, unsure, p2 = {}, {}, {}
    for a, s1, s2 in (('A', o.sheetA, o.pass2A), ('B', o.sheetB, o.pass2B)):
        listed[a], unsure[a], p2[a] = collections.defaultdict(set), collections.defaultdict(set), {}
        for r in rows(s1):
            rid, c = (r.get('run_id') or '').strip(), norm(r.get('deviation_code'))
            if not c:
                continue
            if rid not in key:
                warnings.append('%s pass 1: unknown run_id %r' % (a, rid)); continue
            base = c[:-1].strip() if c.endswith('?') else c
            if not VOCAB.match(base):
                warnings.append('%s pass 1: code outside the vocabulary: %s %s' % (a, rid, c))
            (unsure if c.endswith('?') else listed)[a][rid].add(base)
            disp.setdefault((rid, base), (r.get('deviation_code') or '').strip().rstrip('?').strip())
        missing = [r for r in key if r not in listed[a] and r not in unsure[a]]
        if missing:
            warnings.append('%s pass 1: %d runs without any row: %s' % (a, len(missing), ' '.join(missing[:10]) + (' ...' if len(missing) > 10 else '')))
        for r in rows(s2):
            v = norm(r.get('verdict'))
            if v not in ('real', 'wrong', 'indeterminate'):
                warnings.append('%s pass 2: invalid or empty verdict %r for %s %s (treated as unanswered)' % (a, v, r.get('run_id'), r.get('deviation_code')))
                continue
            p2[a][((r.get('run_id') or '').strip(), norm(r.get('deviation_code')))] = v
        h = s2 + '.pass1-sha256'
        if os.path.exists(h):
            if open(h).read().split()[0] != hashlib.sha256(open(s1, 'rb').read()).hexdigest():
                warnings.append('%s: the pass-1 sheet differs from the one pass 2 was generated from (%s)' % (a, h))
        else:
            warnings.append('%s: no %s, pass 1 not verified unchanged' % (a, os.path.basename(h)))

    def verdict(a, it):
        return 'listed' if it[1] in listed[a][it[0]] else p2[a].get(it, 'unanswered')

    present = lambda v: v in ('listed', 'real')
    items = []
    for it in sorted(rep_set):
        va, vb = verdict('A', it), verdict('B', it)
        if it[1] in primary[it[0]]: cat = 'primary'
        elif present(va) and present(vb): cat = 'consequence'
        elif va == 'wrong' and vb == 'wrong': cat = 'wrong'
        else: cat = 'indeterminate'
        items.append(dict(run_id=it[0], operator=op[it[0]], code=disp[it], key=it, A=va, B=vb, category=cat,
                          strict='correct' if present(va) and present(vb) else 'wrong' if va == vb == 'wrong' else 'indeterminate'))
    unanswered = {a: sum(1 for i in items if i[a] == 'unanswered') for a in 'AB'}
    if any(unanswered.values()):
        warnings.append('reported items with neither a pass-1 row nor a pass-2 verdict: A %d, B %d' % (unanswered['A'], unanswered['B']))
    mut = [i for i in items if i['operator'] != 'none']
    occ = collections.Counter(i['category'] for i in mut)
    # distinct items (operator, code)
    groups = collections.defaultdict(list)
    for i in mut: groups[(i['operator'], i['code'])].append(i)
    dist, mixed = collections.Counter(), []
    for g, its in sorted(groups.items()):
        cs = {i['category'] for i in its}
        if len(cs) == 1: c = cs.pop()
        elif cs <= {'primary', 'consequence'}: c = 'consequence'
        else: c = 'indeterminate'; mixed.append((g, sorted(collections.Counter(i['category'] for i in its).items())))
        dist[c] += 1
    dist_strict = collections.Counter()
    for g, its in groups.items():
        cs = {i['strict'] for i in its}; dist_strict[cs.pop() if len(cs) == 1 else 'indeterminate'] += 1
    occ_strict = collections.Counter(i['strict'] for i in mut)

    # reports and operators
    runs_mut = sorted(r for r in key if op[r] != 'none')
    byrun = collections.defaultdict(list)
    for i in mut: byrun[i['run_id']].append(i)
    wrong_rep = sum(1 for r in runs_mut if any(i['category'] == 'wrong' for i in byrun[r]))
    ind_rep = sum(1 for r in runs_mut if any(i['category'] == 'indeterminate' for i in byrun[r]))
    ops = collections.defaultdict(list)
    for r in runs_mut: ops[op[r]].append(r)
    prim_rep = lambda r: primary[r] <= {norm(c) for rr, c in reported if rr == r}
    good = [x for x, rs in ops.items() if all(prim_rep(r) and not any(i['category'] == 'wrong' for i in byrun[r]) for r in rs)]
    clean = [x for x in good if not any(i['category'] == 'indeterminate' for r in ops[x] for i in byrun[r])]
    unchanged = {a: sum(1 for r in key if op[r] == 'none' and listed[a][r] <= {'none'} and not unsure[a][r]) for a in 'AB'}
    n_none = sum(1 for r in key if op[r] == 'none')

    # agreement
    k_occ = kappa([('present' if present(i['A']) else 'wrong' if i['A'] == 'wrong' else 'indeterminate',
                    'present' if present(i['B']) else 'wrong' if i['B'] == 'wrong' else 'indeterminate') for i in mut],
                  ['present', 'wrong', 'indeterminate'])
    both_p2 = [i for i in mut if i['A'] not in ('listed', 'unanswered') and i['B'] not in ('listed', 'unanswered')]
    k_p2 = kappa([(i['A'], i['B']) for i in both_p2], ['real', 'wrong', 'indeterminate'])

    def dverd(its, a):
        vs = {('present' if present(i[a]) else 'wrong' if i[a] == 'wrong' else 'indeterminate') for i in its}
        return vs.pop() if len(vs) == 1 else 'mixed'
    k_dist = kappa([(dverd(its, 'A'), dverd(its, 'B')) for its in groups.values()], ['present', 'wrong', 'indeterminate', 'mixed'])
    p1 = collections.Counter('both' if i['A'] == 'listed' and i['B'] == 'listed' else 'one' if 'listed' in (i['A'], i['B']) else 'neither' for i in mut)
    universe = set(rep_set) | {(r, c) for a in 'AB' for r, cs in listed[a].items() for c in cs if c != 'none'}
    k_p1 = kappa([(u[1] in listed['A'][u[0]], u[1] in listed['B'][u[0]]) for u in universe], [True, False])
    k_p1_rep = kappa([(i['A'] == 'listed', i['B'] == 'listed') for i in mut], [True, False])
    per_item = collections.defaultdict(collections.Counter)
    for u in universe:
        la, lb = u[1] in listed['A'][u[0]], u[1] in listed['B'][u[0]]
        per_item[(op[u[0]], disp.get(u, u[1]), u in rep_set)]['both' if la and lb else 'A only' if la else 'B only' if lb else 'neither'] += 1
    extra = {a: collections.Counter((op[r], disp.get((r, c), c)) for r, cs in listed[a].items() for c in cs if c != 'none' and (r, c) not in rep_set) for a in 'AB'}

    # report
    L = []
    if o.banner: L += [o.banner, '']
    L += ['# Precision of the reports on the wire runs: human annotation', '']
    L += ['## Final classification of the reported items', '',
          '| reported items | correct (primary + consequence) | wrong | indeterminate |', '|---|---|---|---|',
          '| distinct (operator, code) pairs: %d | %d (%d + %d) | %d | %d |' % (len(groups), dist['primary'] + dist['consequence'], dist['primary'], dist['consequence'], dist['wrong'], dist['indeterminate']),
          '| occurrences in the %d mutated runs: %d | %d (%d + %d) | %d | %d |' % (len(runs_mut), len(mut), occ['primary'] + occ['consequence'], occ['primary'], occ['consequence'], occ['wrong'], occ['indeterminate']), '',
          'Rule (as ../precision/compare.py): primary items are correct; another item is correct (consequence) if both annotators',
          'listed it in pass 1 or judged it real in pass 2, wrong if both judged it wrong, indeterminate otherwise.',
          'Without the exemption of primary items (correct only if present for both annotators): distinct %d correct / %d wrong / %d indeterminate; occurrences %d / %d / %d.'
          % (dist_strict['correct'], dist_strict['wrong'], dist_strict['indeterminate'], occ_strict['correct'], occ_strict['wrong'], occ_strict['indeterminate']), '',
          '- reported items in the %d mutated runs: %d' % (len(runs_mut), len(mut))]
    for c in ('primary', 'consequence', 'wrong', 'indeterminate'): L.append('  - %s: %d' % (c, occ.get(c, 0)))
    L += ['- reports with at least one wrong item: %d of %d' % (wrong_rep, len(runs_mut)),
          '- reports with at least one indeterminate item: %d of %d' % (ind_rep, len(runs_mut)),
          '- operators with the primary deviations in every report and no wrong item: %d of %d (%d also without indeterminate items)' % (len(good), len(ops), len(clean)),
          '- pass 1, reported items listed by both annotators / by one / by neither: %d / %d / %d' % (p1['both'], p1['one'], p1['neither']),
          '- unchanged logins annotated as conforming: A %d of %d, B %d of %d' % (unchanged['A'], n_none, unchanged['B'], n_none), '',
          '## Agreement of the two annotators', '',
          '- pass-2 verdicts (real / wrong / indeterminate), occurrences that both annotators judged in pass 2: ' + fmt(*k_p2),
          '- verdict per reported occurrence (present = listed or real / wrong / indeterminate): ' + fmt(*k_occ),
          '- verdict per distinct item (the annotator\'s verdict if equal on all occurrences, else mixed): ' + fmt(*k_dist),
          '- pass 1, presence of a deviation (listed / not listed), over the reported occurrences and those listed by either annotator: ' + fmt(*k_p1),
          '- pass 1, presence of a deviation, over the reported occurrences only: ' + fmt(*k_p1_rep),
          '', 'Pass-1 kappa is computed over a set of items that someone reported or listed, not over all possible deviations,',
          'so it understates chance agreement on absent deviations; read it with the observed agreement.', '',
          '## Items not classified as primary or consequence', '', '| operator | code | runs | A | B | category |', '|---|---|---|---|---|---|']
    g = collections.Counter((i['operator'], i['code'], i['A'], i['B'], i['category']) for i in mut if i['category'] in ('wrong', 'indeterminate'))
    for (x, c, a, b, k), n in sorted(g.items()): L.append('| %s | %s | %d | %s | %s | %s |' % (x, c, n, a, b, k))
    if mixed:
        L += ['', 'Distinct items whose occurrences have different categories (counted as indeterminate):']
        L += ['- %s %s: %s' % (g[0], g[1], ', '.join('%s %d' % kv for kv in cs)) for g, cs in mixed]
    L += ['', '## Deviations listed by an annotator and not reported by MSC Checker', '', '| annotator | operator | code | runs |', '|---|---|---|---|']
    for a in 'AB':
        for (x, c), n in sorted(extra[a].items()): L.append('| %s | %s | %s | %d |' % (a, x, c, n))
    L += ['', '## Pass 1 agreement per item (runs)', '', '| operator | code | reported | both | A only | B only | neither |', '|---|---|---|---|---|---|---|']
    for (x, c, rp), cnt in sorted(per_item.items()):
        L.append('| %s | %s | %s | %d | %d | %d | %d |' % (x, c, 'yes' if rp else 'no', cnt['both'], cnt['A only'], cnt['B only'], cnt['neither']))
    if warnings:
        L += ['', '## Warnings', ''] + ['- ' + w for w in warnings]
    md = '\n'.join(L) + '\n'
    open(o.out + '.md', 'w').write(md)
    res = dict(banner=o.banner, distinct=dict(n=len(groups), **dist), occurrences=dict(n=len(mut), **occ),
               strict=dict(distinct=dict(dist_strict), occurrences=dict(occ_strict)),
               reports_with_wrong=wrong_rep, reports_with_indeterminate=ind_rep, operators=len(ops),
               operators_primary_and_no_wrong=len(good), operators_also_no_indeterminate=len(clean),
               pass1_reported=dict(p1), unchanged_conforming=unchanged,
               kappa=dict(pass2=k_p2, occurrence=k_occ, distinct=k_dist, pass1=k_p1, pass1_reported=k_p1_rep),
               non_agreed=[{k: v for k, v in i.items() if k != 'key'} for i in mut if i['category'] in ('wrong', 'indeterminate')],
               extra={a: {'%s %s' % k: n for k, n in sorted(extra[a].items())} for a in 'AB'}, warnings=warnings)
    json.dump(res, open(o.out + '.json', 'w'), indent=1)
    print(md)


if __name__ == '__main__':
    main()
