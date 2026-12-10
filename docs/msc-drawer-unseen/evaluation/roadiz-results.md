# roadiz

| Release | Scenario | Runs | Code-to-token (IdP) | Outcome | Strict profile | Relaxed profile |
|---|---|---|---|---|---|---|
| 2.7.17 | conforming | 5 | CODE_TO_TOKEN | 200 /app Login completed. Logged in as tester@example.org | field:T4.Authorization | none |
| 2.7.17 | code-injection | 5 | CODE_TO_TOKEN | 200 /app Login completed. Logged in as tester@example.org | constraint:C8, constraint:C9, field:T4.Authorization, missing:T2 | constraint:C8, constraint:C9, missing:T2 |
| 2.7.18 | conforming | 5 | CODE_TO_TOKEN | 200 /app Login completed. Logged in as tester@example.org | field:T4.Authorization | none |
| 2.7.18 | code-injection | 5 | CODE_TO_TOKEN | 401 /callback Login rejected: RZ\Roadiz\OpenId\Exception\OpenIdAuthenticationExce | constraint:C8, field:T4.Authorization, missing:T2, missing:T6, unexpected:Error | constraint:C8, missing:T2, missing:T6, unexpected:Error |

strict: C9 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 10

relaxed: C9 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0
