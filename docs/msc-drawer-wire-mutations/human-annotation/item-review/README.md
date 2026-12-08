# Human review of the reported items (precision)

`annotations.xlsx` is the review sheet filled in by two human annotators, working separately: one row per
distinct item reported by MSC Checker on the wire runs (84 pairs of operator and code, each in five runs of
the kit under the identifiers of `../runs/`). Each annotator gave a verdict (real, wrong, indeterminate) and
evidence. The sheet shows the operator and the code: this is a review of the reported items, not the blind
two-pass annotation described in `../README.md`, whose pass 1 was not done.

The "Claude" columns are a language-model reading kept for comparison; they were not shown to the annotators.
`annotations.csv` is the sheet "Annotations" exported as UTF-8 CSV.

Result (rule: correct if both say real, wrong if both say wrong, indeterminate otherwise): 84 correct,
0 wrong, 0 indeterminate; same verdict on 84 of 84 items; Cohen's kappa undefined (one category only).
Neither annotator recorded the choices on cases A, B, C of the instructions.
Numbers for the paper: `scripts/item_review_numbers.py annotations.csv` in the paper sources.
