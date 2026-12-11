# airflow-keycloak

| Release | Scenario | Runs | Code-to-token (IdP) | Outcome | Strict profile | Relaxed profile |
|---|---|---|---|---|---|---|
| 0.6.0 | conforming | 5 | CODE_TO_TOKEN | 200 / Airflow | constraint:C3, constraint:C7, field:T3.state, field:T4.Authorization | constraint:C3, constraint:C7 |
| 0.6.0 | login-csrf | 5 | CODE_TO_TOKEN | 200 / Airflow | constraint:C22, constraint:C23, field:T3.state, field:T4.Authorization, missing:T1, missing:T2 | constraint:C22, constraint:C23, missing:T1, missing:T2 |
| 0.7.0 | conforming | 5 | CODE_TO_TOKEN | 200 / Airflow | field:T4.Authorization | none |
| 0.7.0 | login-csrf | 5 | none | 403 /auth/login_callback Invalid OAuth state parameter | constraint:C22, constraint:C3, missing:T1, missing:T2, missing:T4, missing:T5, unexpected:Error | constraint:C22, constraint:C3, missing:T1, missing:T2, missing:T4, missing:T5, unexpected:Error |

strict: C23 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 10

relaxed: C23 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 5
