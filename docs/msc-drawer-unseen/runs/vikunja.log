# vikunja

| Release | Scenario | Runs | Code-to-token (IdP) | Outcome | Strict profile | Relaxed profile |
|---|---|---|---|---|---|---|
| 2.3.0 | conforming | 5 | CODE_TO_TOKEN | 200 logged in as tester  | field:T1.nonce | none |
| 2.3.0 | email-fallback | 5 | CODE_TO_TOKEN | 200 logged in as victim  | constraint:C24, constraint:C25, field:T1.nonce | none |
| 2.4.0 | conforming | 5 | CODE_TO_TOKEN | 200 logged in as tester  | field:T1.nonce | none |
| 2.4.0 | email-fallback | 5 | CODE_TO_TOKEN | 200 logged in as vk-attacker  | constraint:C24, constraint:C25, field:T1.nonce | none |

strict: C25 in affected attack runs 5/5, in fixed attack runs 5/5; flagged conforming runs 10

relaxed: C25 in affected attack runs 0/5, in fixed attack runs 0/5; flagged conforming runs 0
