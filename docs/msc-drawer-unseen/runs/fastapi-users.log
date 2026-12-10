# fastapi-users

| Release | Scenario | Runs | Code-to-token (IdP) | Outcome | Strict profile | Relaxed profile |
|---|---|---|---|---|---|---|
| 15.0.1 | conforming | 5 | CODE_TO_TOKEN | 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI1M / 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI4N / 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIwY / 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxY / 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhM | field:T1.nonce | none |
| 15.0.1 | login-csrf | 5 | CODE_TO_TOKEN | 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJiN / 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJiO / 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJjZ / 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJlN / 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJlZ | constraint:C3, constraint:C7, missing:T1, missing:T2 | constraint:C3, constraint:C7, missing:T1, missing:T2 |
| 15.0.2 | conforming | 5 | CODE_TO_TOKEN | 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI5M / 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI5N / 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI5O / 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIzY | field:T1.nonce | none |
| 15.0.2 | login-csrf | 5 | CODE_TO_TOKEN | 400 /callback {"detail":"OAUTH_INVALID_STATE"} | constraint:C3, constraint:C7, missing:T1, missing:T2, unexpected:Error | constraint:C3, constraint:C7, missing:T1, missing:T2, unexpected:Error |

strict: C7 in affected attack runs 5/5, in fixed attack runs 5/5; flagged conforming runs 10

relaxed: C7 in affected attack runs 5/5, in fixed attack runs 5/5; flagged conforming runs 0
