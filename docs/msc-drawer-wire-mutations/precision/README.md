# Precision of the reports on the wire runs

`../evaluation/wire-results.md` counts a run as passed when the report of MSC Checker contains the primary
deviations of the operator. The 120 mutated runs contain 420 reported items; 300 of them are not primary and were
never adjudicated. This analysis asks how many of the reported items are correct, and how many reports contain a
wrong item. The reports are those recorded in `../evaluation/wire-report.json`; MSC Checker is not run again.

## Protocol (committed before any annotation)

1. `make_kit.py` builds a blind kit: for each of the 125 runs (120 mutated, 5 unchanged), under a random
   identifier, the event log, the outcome log of the browser driver without the line that names the operator, and
   the token-request log of the Client; the profile (`model.json`, the OIDC model with C8) and `INSTRUCTIONS.md`.
   The kit contains neither the operator nor any report of MSC Checker. `key.json` maps identifiers to runs.
2. Two annotators work separately, each on a copy of the kit, and list for every run the deviations from the
   profile that they can document, with the evidence (`annotations-A.csv`, `annotations-B.csv`). The annotators
   are two software agents (Claude Opus 5.5 for A and Claude Sonnet 5.5 for B, started without the context of the development
   and without access to this repository); they are not human analysts, and neither is independent of the authors
   in the sense of a third party. Human annotation on the same kit is possible and is not part of this analysis.
3. Pass 2: each annotator receives, for every item of a report that is absent from the annotator's own list, the
   item and the run, and answers `real` (a deviation from the profile documented by the files, with the evidence),
   `wrong`, or `indeterminate` (`adjudication-A.csv`, `adjudication-B.csv`). The first-pass lists are kept unchanged.
4. `compare.py` classifies each reported item:
   - `primary`: one of the deviations fixed for the operator before the runs (`../evaluation/wire_eval.py`);
   - `consequence`: not primary, and judged present by both annotators (in pass 1 or `real` in pass 2);
   - `wrong`: judged `wrong` by both annotators;
   - `indeterminate`: any other outcome (one `indeterminate`, or the annotators disagree); disagreements are listed.
   An item marked with `?` in pass 1 counts as absent from the list and goes to pass 2.

## Measures (fixed in advance)

- items correct (primary or consequence) / wrong / indeterminate, over the 420 reported items;
- reports with at least one wrong item, over 120; reports with at least one indeterminate item, over 120;
- operators, over 24, for which every report contains the primary deviations and no wrong item;
- agreement of the two annotators in pass 1 on the reported items (both list it / only one / neither), and the
  deviations that an annotator lists and MSC Checker did not report, by code.

No expectation on the values is stated: this is a measurement, not a test of a hypothesis.

## Results

`precision-results.md` and `.json`, from `annotations-A.csv`, `annotations-B.csv` (pass 1) and `adjudication-*.csv`
(pass 2). The items of pass 2 are listed with their verdicts in `adjudication-*.csv`; two empty files `pass2-items-*.csv`, which
`compare.py` never read, were removed on 2026-12-07.

- Of the 420 reported items, 405 are correct (120 primary, 285 consequences), none is wrong, and 15 are
  indeterminate. In pass 1 both annotators listed 380 of the 420 items, one of them 25, neither 15.
- No report contains a wrong item; 10 of 120 contain an indeterminate one.
- For 23 of 24 operators every report contains the primary deviations and no wrong item (22 also without
  indeterminate items); the exception is `insert-anomalous`, as in `../evaluation/wire-results.md`.
- The 15 indeterminate items are equality constraints reported when one operand is missing: C5 and C6 for the
  inserted GET token request, which carries no code and no redirect_uri (annotator A: real; B: indeterminate), and C3
  for a callback without parameters after the changed response_type (A listed it; B: indeterminate). The profile does
  not say whether a constraint on a missing value is violated, and the missing field is reported in each of these runs.
- Annotator A lists three deviations that MSC Checker does not report, all of the same kind (15 items): C2 and C3
  when T1 sends no state, C8 when the token response has no ID Token. MSC Checker records these constraints as not
  evaluable and reports the missing fields.
- The five unchanged logins are annotated as conforming by both.

## Limits

Both annotators are software agents. Each wrote a script of its own from the profile and the instructions to apply
the rules to the 125 traces; annotator A reports reading by hand the runs of pass 2, annotator B a dozen traces in
pass 1 and two in pass 2. The analysis therefore measures the agreement of the reports with two readings of the same
profile made without the reports and without MSC Checker, not the judgment of human analysts, and it says nothing on
whether a correct item helps a diagnosis. The five runs of an operator are scripted repetitions with the same codes,
so the 420 items are 84 distinct (operator, code) pairs.
