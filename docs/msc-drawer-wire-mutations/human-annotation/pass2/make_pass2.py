#!/usr/bin/env python3
"""Pass 2: from an annotator's CLOSED pass-1 sheet, writes the pass-2 sheet listing every item reported by MSC Checker
(reported-items.csv: 420 occurrences, 84 distinct operator/code pairs) that the annotator did not list in pass 1.
An item written with a trailing '?' in pass 1 counts as not listed. Codes are compared after trimming spaces,
case-insensitively. Also writes <pass2 sheet>.pass1-sha256 with the hash of the pass-1 sheet, so that score.py can
verify that pass 1 was not changed after pass 2 was handed over.

Usage: python3 pass2/make_pass2.py sheet-A.csv pass2-A.csv
Columns of the output: run_id, deviation_code, verdict (to fill: real | wrong | indeterminate), evidence (to fill).
Python 3 standard library only."""
import csv, hashlib, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))


def norm(c):
    return c.strip().lower()


def rows(path):
    """csv.DictReader over the file, skipping lines that start with '#' (comments)."""
    with open(path, encoding='utf-8-sig', newline='') as f:
        return list(csv.DictReader(l for l in f if not l.startswith('#')))


def listed(path):
    out = set()
    for r in rows(path):
        c = norm(r.get('deviation_code') or '')
        if c and not c.endswith('?'):
            out.add(((r.get('run_id') or '').strip(), c))
    return out


def main(p1, p2):
    lst = listed(p1)
    items = [(r['run_id'], r['deviation_code']) for r in rows(os.path.join(HERE, 'reported-items.csv'))]
    todo = [i for i in items if (i[0], norm(i[1])) not in lst]
    with open(p2, 'w', newline='', encoding='utf-8') as f:
        w = csv.writer(f); w.writerow(['run_id', 'deviation_code', 'verdict', 'evidence'])
        for rid, code in todo:
            w.writerow([rid, code, '', ''])
    open(p2 + '.pass1-sha256', 'w').write(hashlib.sha256(open(p1, 'rb').read()).hexdigest() + '  ' + os.path.basename(p1) + '\n')
    print('%d reported items, %d listed in pass 1, %d written to %s' % (len(items), len(items) - len(todo), len(todo), p2))


if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
