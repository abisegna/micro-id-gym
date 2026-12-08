# Pass 2 (hand over only after the annotator's pass 1 is closed)

This folder contains the items reported by MSC Checker (`reported-items.csv`: 420 occurrences in the 120 mutated
runs, 84 distinct operator/code pairs; the five unchanged logins have no reported item). Do not give it, or anything
derived from it, to an annotator before that annotator has handed in the pass-1 sheet.

## Coordinator

1. Receive the closed pass-1 sheet, e.g. `sheet-A.csv`; keep a copy and do not let it be edited afterwards.
2. Run `python3 pass2/make_pass2.py sheet-A.csv pass2-A.csv` (from `human-annotation/`). It writes `pass2-A.csv`
   with every reported item that the annotator did not list (rows with `?` count as not listed), and
   `pass2-A.csv.pass1-sha256`, the hash of the pass-1 sheet that `score.py` checks. Items the annotator already
   listed are not asked again; together, pass 1 and pass 2 cover all 420 occurrences.
3. Give the annotator `pass2-A.csv` and the instructions below. Same for B, separately.

## Annotator

Each row of `pass2-*.csv` is a deviation code, in the vocabulary of `profile.md`, proposed for one run. It was not in
your pass-1 list. Look at the run again (same files, same profile) and fill:

- `verdict`: `real` if the files of that run document this deviation from the profile; `wrong` if they show that the
  deviation is not there (e.g. the field is present, the values are equal); `indeterminate` if you cannot decide, for
  example because the profile does not settle the case.
- `evidence`: the event number(s) and values (for `real` or `wrong`), or the reason (for `indeterminate`).

Do not change your pass-1 sheet, do not add rows, and work alone. The proposed items are not necessarily right.
