# SYNTHETIC — NOT RESULTS: output of score.py on invented sheets (test only)

# Precision of the reports on the wire runs: human annotation

## Final classification of the reported items

| reported items | correct (primary + consequence) | wrong | indeterminate |
|---|---|---|---|
| distinct (operator, code) pairs: 84 | 58 (24 + 34) | 0 | 26 |
| occurrences in the 120 mutated runs: 420 | 389 (120 + 269) | 0 | 31 |

Rule (as ../precision/compare.py): primary items are correct; another item is correct (consequence) if both annotators
listed it in pass 1 or judged it real in pass 2, wrong if both judged it wrong, indeterminate otherwise.
Without the exemption of primary items (correct only if present for both annotators): distinct 45 correct / 0 wrong / 39 indeterminate; occurrences 373 / 0 / 47.

- reported items in the 120 mutated runs: 420
  - primary: 120
  - consequence: 269
  - wrong: 0
  - indeterminate: 31
- reports with at least one wrong item: 0 of 120
- reports with at least one indeterminate item: 26 of 120
- operators with the primary deviations in every report and no wrong item: 23 of 24 (11 also without indeterminate items)
- pass 1, reported items listed by both annotators / by one / by neither: 274 / 135 / 11
- unchanged logins annotated as conforming: A 5 of 5, B 5 of 5

## Agreement of the two annotators

- pass-2 verdicts (real / wrong / indeterminate), occurrences that both annotators judged in pass 2: n = 11, observed agreement 0.636, Cohen's kappa -0.158
- verdict per reported occurrence (present = listed or real / wrong / indeterminate): n = 420, observed agreement 0.888, Cohen's kappa -0.039
- verdict per distinct item (the annotator's verdict if equal on all occurrences, else mixed): n = 84, observed agreement 0.548, Cohen's kappa -0.223
- pass 1, presence of a deviation (listed / not listed), over the reported occurrences and those listed by either annotator: n = 423, observed agreement 0.674, Cohen's kappa -0.047
- pass 1, presence of a deviation, over the reported occurrences only: n = 420, observed agreement 0.679, Cohen's kappa -0.041

Pass-1 kappa is computed over a set of items that someone reported or listed, not over all possible deviations,
so it understates chance agreement on absent deviations; read it with the observed agreement.

## Items not classified as primary or consequence

| operator | code | runs | A | B | category |
|---|---|---|---|---|---|
| delete-T1 | missing:T3 | 1 | listed | indeterminate | indeterminate |
| delete-T1 | missing:T3 | 1 | listed | wrong | indeterminate |
| delete-T2 | missing:T3 | 1 | listed | indeterminate | indeterminate |
| delete-T2 | unexpected:Error | 2 | listed | indeterminate | indeterminate |
| delete-T3 | missing:T4 | 1 | listed | indeterminate | indeterminate |
| delete-T3 | missing:T4 | 1 | listed | wrong | indeterminate |
| drop-T1-state | field:T3.state | 1 | indeterminate | listed | indeterminate |
| drop-T1-state | missing:T4 | 1 | indeterminate | listed | indeterminate |
| drop-T1-state | missing:T5 | 1 | listed | wrong | indeterminate |
| insert-anomalous | constraint:C5 | 1 | listed | indeterminate | indeterminate |
| insert-anomalous | field:T4.code | 1 | wrong | real | indeterminate |
| insert-anomalous | field:T4.grant_type | 1 | listed | indeterminate | indeterminate |
| insert-anomalous | unexpected:duplicate:TokenRequest | 1 | listed | wrong | indeterminate |
| insert-error | unexpected:duplicate:TokenRequest | 1 | real | wrong | indeterminate |
| replay-T4 | unexpected:Error | 1 | wrong | listed | indeterminate |
| tamper-T1-redirect | missing:T2 | 1 | indeterminate | listed | indeterminate |
| tamper-T1-redirect | missing:T3 | 2 | listed | wrong | indeterminate |
| tamper-T1-redirect | missing:T4 | 1 | listed | indeterminate | indeterminate |
| tamper-T1-redirect | unexpected:Error | 1 | indeterminate | listed | indeterminate |
| tamper-T1-response_type | malformed:T3 | 1 | listed | indeterminate | indeterminate |
| tamper-T1-response_type | missing:T2 | 1 | listed | wrong | indeterminate |
| tamper-T1-response_type | missing:T4 | 1 | listed | wrong | indeterminate |
| tamper-T1-response_type | missing:T5 | 1 | indeterminate | listed | indeterminate |
| tamper-T2-state | unexpected:Error | 1 | listed | indeterminate | indeterminate |
| tamper-T2-state | unexpected:Error | 1 | listed | wrong | indeterminate |
| tamper-T3-code | missing:T5 | 1 | wrong | listed | indeterminate |
| tamper-T3-code | unexpected:Error | 1 | real | wrong | indeterminate |
| tamper-T4-code | unexpected:Error | 1 | wrong | listed | indeterminate |
| tamper-T4-redirect | missing:T5 | 1 | listed | indeterminate | indeterminate |

Distinct items whose occurrences have different categories (counted as indeterminate):
- delete-T1 missing:T3: consequence 3, indeterminate 2
- delete-T2 missing:T3: consequence 4, indeterminate 1
- delete-T2 unexpected:Error: consequence 3, indeterminate 2
- delete-T3 missing:T4: consequence 3, indeterminate 2
- drop-T1-state field:T3.state: consequence 4, indeterminate 1
- drop-T1-state missing:T4: consequence 4, indeterminate 1
- drop-T1-state missing:T5: consequence 4, indeterminate 1
- insert-anomalous constraint:C5: consequence 4, indeterminate 1
- insert-anomalous field:T4.code: consequence 4, indeterminate 1
- insert-anomalous field:T4.grant_type: consequence 4, indeterminate 1
- insert-anomalous unexpected:duplicate:TokenRequest: consequence 4, indeterminate 1
- insert-error unexpected:duplicate:TokenRequest: consequence 4, indeterminate 1
- replay-T4 unexpected:Error: consequence 4, indeterminate 1
- tamper-T1-redirect missing:T2: consequence 4, indeterminate 1
- tamper-T1-redirect missing:T3: consequence 3, indeterminate 2
- tamper-T1-redirect missing:T4: consequence 4, indeterminate 1
- tamper-T1-redirect unexpected:Error: consequence 4, indeterminate 1
- tamper-T1-response_type malformed:T3: consequence 4, indeterminate 1
- tamper-T1-response_type missing:T2: consequence 4, indeterminate 1
- tamper-T1-response_type missing:T4: consequence 4, indeterminate 1
- tamper-T1-response_type missing:T5: consequence 4, indeterminate 1
- tamper-T2-state unexpected:Error: consequence 3, indeterminate 2
- tamper-T3-code missing:T5: consequence 4, indeterminate 1
- tamper-T3-code unexpected:Error: consequence 4, indeterminate 1
- tamper-T4-code unexpected:Error: consequence 4, indeterminate 1
- tamper-T4-redirect missing:T5: consequence 4, indeterminate 1

## Deviations listed by an annotator and not reported by MSC Checker

| annotator | operator | code | runs |
|---|---|---|---|
| A | delete-T5 | constraint:C8 | 1 |
| A | drop-T5-pragma | constraint:C2 | 1 |
| B | delete-T2 | constraint:C2 | 1 |

## Pass 1 agreement per item (runs)

| operator | code | reported | both | A only | B only | neither |
|---|---|---|---|---|---|---|
| delete-T1 | missing:T1 | yes | 3 | 1 | 1 | 0 |
| delete-T1 | missing:T2 | yes | 4 | 1 | 0 | 0 |
| delete-T1 | missing:T3 | yes | 2 | 2 | 1 | 0 |
| delete-T1 | missing:T4 | yes | 2 | 2 | 1 | 0 |
| delete-T1 | missing:T5 | yes | 4 | 0 | 0 | 1 |
| delete-T2 | constraint:C2 | no | 0 | 0 | 1 | 0 |
| delete-T2 | missing:T2 | yes | 3 | 1 | 1 | 0 |
| delete-T2 | missing:T3 | yes | 4 | 1 | 0 | 0 |
| delete-T2 | missing:T4 | yes | 4 | 1 | 0 | 0 |
| delete-T2 | missing:T5 | yes | 5 | 0 | 0 | 0 |
| delete-T2 | unexpected:Error | yes | 1 | 3 | 1 | 0 |
| delete-T3 | missing:T3 | yes | 5 | 0 | 0 | 0 |
| delete-T3 | missing:T4 | yes | 3 | 2 | 0 | 0 |
| delete-T3 | missing:T5 | yes | 3 | 0 | 1 | 1 |
| delete-T4 | missing:T4 | yes | 2 | 2 | 1 | 0 |
| delete-T4 | missing:T5 | yes | 3 | 2 | 0 | 0 |
| delete-T4 | unexpected:Error | yes | 5 | 0 | 0 | 0 |
| delete-T5 | constraint:C8 | no | 0 | 1 | 0 | 0 |
| delete-T5 | missing:T5 | yes | 3 | 2 | 0 | 0 |
| delete-T5 | unexpected:Error | yes | 5 | 0 | 0 | 0 |
| drop-T1-state | field:T1.state | yes | 4 | 0 | 1 | 0 |
| drop-T1-state | field:T2.state | yes | 4 | 1 | 0 | 0 |
| drop-T1-state | field:T3.state | yes | 4 | 0 | 1 | 0 |
| drop-T1-state | missing:T4 | yes | 4 | 0 | 1 | 0 |
| drop-T1-state | missing:T5 | yes | 4 | 1 | 0 | 0 |
| drop-T1-state | unexpected:Error | yes | 4 | 1 | 0 | 0 |
| drop-T4-authorization | field:T4.Authorization | yes | 3 | 0 | 2 | 0 |
| drop-T4-authorization | malformed:T4 | yes | 2 | 2 | 1 | 0 |
| drop-T4-authorization | missing:T5 | yes | 4 | 1 | 0 | 0 |
| drop-T4-authorization | unexpected:Error | yes | 3 | 1 | 1 | 0 |
| drop-T5-id_token | field:T5.id_token | yes | 4 | 1 | 0 | 0 |
| drop-T5-pragma | constraint:C2 | no | 0 | 1 | 0 | 0 |
| drop-T5-pragma | field:T5.Pragma | yes | 3 | 0 | 1 | 1 |
| insert-anomalous | constraint:C5 | yes | 4 | 1 | 0 | 0 |
| insert-anomalous | constraint:C6 | yes | 4 | 1 | 0 | 0 |
| insert-anomalous | field:T4.Authorization | yes | 2 | 1 | 2 | 0 |
| insert-anomalous | field:T4.code | yes | 2 | 2 | 0 | 1 |
| insert-anomalous | field:T4.grant_type | yes | 3 | 1 | 1 | 0 |
| insert-anomalous | field:T4.redirect_uri | yes | 4 | 1 | 0 | 0 |
| insert-anomalous | malformed:T4 | yes | 5 | 0 | 0 | 0 |
| insert-anomalous | unexpected:Error | yes | 5 | 0 | 0 | 0 |
| insert-anomalous | unexpected:duplicate:TokenRequest | yes | 2 | 2 | 1 | 0 |
| insert-error | constraint:C5 | yes | 5 | 0 | 0 | 0 |
| insert-error | unexpected:Error | yes | 2 | 1 | 1 | 1 |
| insert-error | unexpected:duplicate:TokenRequest | yes | 4 | 0 | 0 | 1 |
| move-T4-code-query | location:T4.code | yes | 3 | 1 | 1 | 0 |
| move-T4-code-query | missing:T5 | yes | 2 | 0 | 3 | 0 |
| move-T4-code-query | unexpected:Error | yes | 3 | 1 | 1 | 0 |
| replay-T3 | unexpected:Error | yes | 5 | 0 | 0 | 0 |
| replay-T3 | unexpected:duplicate:Callback | yes | 1 | 1 | 3 | 0 |
| replay-T3 | unexpected:duplicate:TokenRequest | yes | 4 | 0 | 0 | 1 |
| replay-T4 | unexpected:Error | yes | 4 | 0 | 1 | 0 |
| replay-T4 | unexpected:duplicate:TokenRequest | yes | 2 | 2 | 1 | 0 |
| swap-T5-id_token | constraint:C8 | yes | 1 | 2 | 1 | 1 |
| tamper-T1-redirect | constraint:C1 | yes | 1 | 2 | 2 | 0 |
| tamper-T1-redirect | missing:T2 | yes | 4 | 0 | 1 | 0 |
| tamper-T1-redirect | missing:T3 | yes | 2 | 2 | 1 | 0 |
| tamper-T1-redirect | missing:T4 | yes | 3 | 2 | 0 | 0 |
| tamper-T1-redirect | missing:T5 | yes | 2 | 2 | 1 | 0 |
| tamper-T1-redirect | unexpected:Error | yes | 4 | 0 | 1 | 0 |
| tamper-T1-response_type | constraint:C3 | yes | 5 | 0 | 0 | 0 |
| tamper-T1-response_type | field:T3.code | yes | 4 | 1 | 0 | 0 |
| tamper-T1-response_type | field:T3.state | yes | 3 | 2 | 0 | 0 |
| tamper-T1-response_type | malformed:T3 | yes | 3 | 1 | 1 | 0 |
| tamper-T1-response_type | missing:T2 | yes | 3 | 2 | 0 | 0 |
| tamper-T1-response_type | missing:T4 | yes | 4 | 1 | 0 | 0 |
| tamper-T1-response_type | missing:T5 | yes | 3 | 1 | 1 | 0 |
| tamper-T1-response_type | unexpected:Error | yes | 1 | 3 | 1 | 0 |
| tamper-T1-response_type | value:T1.response_type | yes | 4 | 1 | 0 | 0 |
| tamper-T2-state | constraint:C2 | yes | 5 | 0 | 0 | 0 |
| tamper-T2-state | constraint:C3 | yes | 4 | 1 | 0 | 0 |
| tamper-T2-state | missing:T4 | yes | 4 | 1 | 0 | 0 |
| tamper-T2-state | missing:T5 | yes | 5 | 0 | 0 | 0 |
| tamper-T2-state | unexpected:Error | yes | 2 | 2 | 1 | 0 |
| tamper-T3-code | constraint:C4 | yes | 1 | 2 | 2 | 0 |
| tamper-T3-code | missing:T5 | yes | 3 | 1 | 1 | 0 |
| tamper-T3-code | unexpected:Error | yes | 2 | 2 | 0 | 1 |
| tamper-T3-state | constraint:C3 | yes | 3 | 2 | 0 | 0 |
| tamper-T3-state | constraint:C7 | yes | 4 | 0 | 0 | 1 |
| tamper-T4-code | constraint:C5 | yes | 4 | 0 | 1 | 0 |
| tamper-T4-code | missing:T5 | yes | 2 | 2 | 1 | 0 |
| tamper-T4-code | unexpected:Error | yes | 2 | 2 | 1 | 0 |
| tamper-T4-redirect | constraint:C6 | yes | 2 | 2 | 0 | 1 |
| tamper-T4-redirect | missing:T5 | yes | 4 | 1 | 0 | 0 |
| tamper-T4-redirect | unexpected:Error | yes | 3 | 2 | 0 | 0 |
| tamper-T5-cache | value:T5.Cache-Control | yes | 4 | 1 | 0 | 0 |
| tamper-T5-token_type | value:T5.token_type | yes | 3 | 2 | 0 | 0 |

## Warnings

- A pass 1: 4 runs without any row: u026 u060 u111 u113
- B pass 1: 6 runs without any row: u016 u017 u021 u032 u094 u111
