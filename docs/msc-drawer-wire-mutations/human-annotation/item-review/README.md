# Human review of the reported items (precision): sheet not used

`annotations.xlsx` is a review sheet with one row per distinct item reported by MSC Checker on the wire runs (84
pairs of operator and code, each in five runs of the kit under the identifiers of `../runs/`), two columns of
verdicts (real, wrong, indeterminate) with evidence for two annotators, and "Claude" columns with a language-model
reading. `annotations.csv` is the sheet "Annotations" exported as UTF-8 CSV. The sheet shows the operator and the
code: it is a review of the reported items, not the blind two-pass annotation described in `../README.md`, whose
pass 1 was not done.

The verdicts of the two annotators are not used as evidence, for three reasons found in the sheet itself:

- every evidence line of both annotators (84 of 84 each) names the run in clear, e.g. `[delete-T1-1]`, and none
  names an identifier `uNNN` of the kit; the names are only in `../KEY-DO-NOT-OPEN/`, so the evidence was not
  written on the blind kit;
- the evidence lines rephrase the "Claude" evidence of the same row (mean similarity of the strings 0.81 for
  annotator 1 and 0.73 for annotator 2; the same truncated URL `http://localhos…` occurs in the three columns in 9
  rows), whereas the instructions require a copy without the "Claude" columns;
- neither annotator recorded the choices on cases A, B, C that the instructions ask for before starting; on the
  missing token request of `delete-T4` both judge real, while their evidence describes the conflict between the
  capture and the Client log that case C asks to decide.

As recorded in the sheet, both annotators judged all 84 items real (84 correct, 0 wrong, 0 indeterminate under the
rule "correct if both say real, wrong if both say wrong, indeterminate otherwise"; Cohen's kappa undefined, one
category only). These numbers are not a measurement of precision by independent annotators and are not to be
reported as one.

The validation is repeated on the candidate kits of `../../precision/human/` (protocol and scorer in its README), with
labels recorded item by item.
