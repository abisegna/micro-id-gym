# nextauth

| Release | Scenario | Runs | Code-to-token (IdP) | Outcome | Strict profile | Relaxed profile |
|---|---|---|---|---|---|---|
| 4.24.14 | conforming | 5 | CODE_TO_TOKEN | 200 / logged in | field:T1.nonce | none |
| 4.24.14 | mixup | 5 | none | 200 / logged in | constraint:C20, constraint:C21, constraint:C6, field:T1.nonce, missing:T2 | constraint:C20, constraint:C21, constraint:C6, missing:T2 |
| 4.24.15 | conforming | 5 | CODE_TO_TOKEN / none | 200 / logged in / no outcome | field:T1.nonce / missing:T1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | missing:T1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error / none |
| 4.24.15 | mixup | 5 | none | 200 /api/auth/signin not logged in | constraint:C20, field:T1.nonce, missing:T2, missing:T4, missing:T5, unexpected:Error | constraint:C20, missing:T2, missing:T4, missing:T5, unexpected:Error |

strict: C21 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 10

relaxed: C21 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 1
