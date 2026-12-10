# lightsaml

| Release | Scenario | Runs | Code-to-token (IdP) | Outcome | Strict profile | Relaxed profile |
|---|---|---|---|---|---|---|
| 4.7.0 | conforming | 5 | none | 200 /app Login completed (SAML). Logged in as tester | none | none |
| 4.7.0 | wrap | 5 | none | 200 /app Login completed (SAML). Logged in as admin | constraint:C22, constraint:C23 | constraint:C22, constraint:C23 |
| 4.7.1 | conforming | 5 | none | 200 /app Login completed (SAML). Logged in as tester | none | none |
| 4.7.1 | wrap | 5 | none | 401 /app not logged in | constraint:C22, missing:T4, unexpected:Error | constraint:C22, missing:T4, unexpected:Error |

strict: C23 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0

relaxed: C23 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0
