# authlib-nonce

| Release | Scenario | Runs | Code-to-token (IdP) | Outcome | Strict profile | Relaxed profile |
|---|---|---|---|---|---|---|
| 1.8.0 | conforming | 5 | CODE_TO_TOKEN | 200 /app Logged in as tester tester@example.org Alice Tester | none | none |
| 1.8.0 | code-injection | 5 | CODE_TO_TOKEN | 200 /app Logged in as tester tester@example.org Alice Tester | constraint:C8, constraint:C9, missing:T2 | constraint:C8, constraint:C9, missing:T2 |
| 1.9.0 | conforming | 5 | CODE_TO_TOKEN | 200 /app Logged in as tester tester@example.org Alice Tester | none | none |
| 1.9.0 | code-injection | 5 | CODE_TO_TOKEN | 400 /cb Callback rejected by the library (InvalidClaimError). | constraint:C8, missing:T2, missing:T6, unexpected:Error | constraint:C8, missing:T2, missing:T6, unexpected:Error |

strict: C9 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0

relaxed: C9 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0
