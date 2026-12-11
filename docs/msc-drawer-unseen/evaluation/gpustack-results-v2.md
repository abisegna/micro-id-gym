# gpustack

| Release | Scenario | Runs | Code-to-token (IdP) | Outcome | Strict profile | Relaxed profile |
|---|---|---|---|---|---|---|
| 2.2.1 | conforming | 5 | none | 200 /v2/users/me {"username":"tester@example.org","is_admin":false,"is_active":tr | none | none |
| 2.2.1 | forge | 5 | none | 200 /v2/users/me {"username":"admin","is_admin":true,"is_active":true,"full_name" | constraint:C22, constraint:C23, field:T3.InResponseTo, field:T3.RelayState, missing:T1, missing:T2 | constraint:C22, constraint:C23, field:T3.InResponseTo, field:T3.RelayState, missing:T1, missing:T2 |
| 2.2.2 | conforming | 5 | none | 200 /v2/users/me {"username":"tester@example.org","is_admin":false,"is_active":tr | none | none |
| 2.2.2 | forge | 5 | none | 401 /v2/users/me {"code":401,"reason":"Unauthorized","message":"Invalid authentic | constraint:C22, field:T3.InResponseTo, field:T3.RelayState, missing:T1, missing:T2, missing:T4 | constraint:C22, field:T3.InResponseTo, field:T3.RelayState, missing:T1, missing:T2, missing:T4 |

strict: C23 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0

relaxed: C23 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0
