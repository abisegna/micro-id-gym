# Precision of the reports on the wire runs

- reported items in the 120 mutated runs: 420
  - primary: 120
  - consequence: 285
  - wrong: 0
  - indeterminate: 15
- reports with at least one wrong item: 0 of 120
- reports with at least one indeterminate item: 10 of 120
- operators with the primary deviations in every report and no wrong item: 23 of 24 (22 also without indeterminate items)
- pass 1, reported items listed by both annotators / by one / by neither: 380 / 25 / 15
- unchanged logins annotated as conforming: A 5 of 5, B 5 of 5

## Items not classified as primary or consequence

| operator | code | runs | A | B | category |
|---|---|---|---|---|---|
| insert-anomalous | constraint:C5 | 5 | real | indeterminate | indeterminate |
| insert-anomalous | constraint:C6 | 5 | real | indeterminate | indeterminate |
| tamper-T1-response_type | constraint:C3 | 5 | listed | indeterminate | indeterminate |

## Deviations listed by an annotator and not reported by MSC Checker

| annotator | operator | code | runs |
|---|---|---|---|
| A | drop-T1-state | constraint:C2 | 5 |
| A | drop-T1-state | constraint:C3 | 5 |
| A | drop-T5-id_token | constraint:C8 | 5 |
