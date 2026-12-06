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
   are two software agents (language models of two different sizes, started without the context of the development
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
