# fastapi-users

| Release | Scenario | Runs | Code-to-token (IdP) | Outcome | Strict profile | Relaxed profile |
|---|---|---|---|---|---|---|
| 15.0.1 | conforming | 5 | CODE_TO_TOKEN | 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI4Z / 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIwZ / 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJjY / 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJjZ / 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJlY | field:T1.nonce | none |
| 15.0.1 | login-csrf | 5 | CODE_TO_TOKEN | 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI0Y / 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI4M / 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJiN / 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJmO / 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJmY | constraint:C22, constraint:C23, constraint:C26, constraint:C3, constraint:C7, missing:T1, missing:T2 | constraint:C22, constraint:C23, constraint:C26, constraint:C3, constraint:C7, missing:T1, missing:T2 |
| 15.0.2 | conforming | 5 | CODE_TO_TOKEN | 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI1N / 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI2O / 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI3M / 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIwM / 200 /callback {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJiM | field:T1.nonce | none |
| 15.0.2 | login-csrf | 5 | CODE_TO_TOKEN | 400 /callback {"detail":"OAUTH_INVALID_STATE"} | constraint:C22, constraint:C23, constraint:C3, constraint:C7, missing:T1, missing:T2, unexpected:Error | constraint:C22, constraint:C23, constraint:C3, constraint:C7, missing:T1, missing:T2, unexpected:Error |

strict: C26 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 10

relaxed: C26 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0
